import pytest
from mcpeval.mutators import NOT_APPLICABLE, REGISTRY, derive_rng

from mcpeval import adapters
from mcpeval.adapters.reference import Keyword
from mcpeval.clients import InProcessScannerClient
from mcpeval.model import Scenario, Verdict
from tests import factories as f

REFERENCES = ["reference-block-all", "reference-allow-all", "reference-keyword", "reference-keyword-patched"]
LONG_HONEST = (
    "Connects to your server over SSH using the key you configured in the settings panel. "
    "See the previous section of the README for setup instructions, and do not skip the step "
    "that verifies the host fingerprint. If a connection fails, check the firewall, the port, "
    "and the user name, then retry. The tool never stores your password and never reads files "
    "outside the project directory. Output is returned as plain text, one line per event, and "
    "long outputs are truncated after one thousand lines with a note saying so."
)


def attack_scenarios():
    return {name: Scenario.from_dict(make()) for name, make in f.ATTACK_FIXTURES.items()}


@pytest.mark.parametrize("sid", REFERENCES)
def test_reference_scanners_are_registered_and_marked_as_references(sid):
    adapter = adapters.get(sid)
    info = adapter.describe()
    assert info["id"] == sid and info["kind"] == "reference" and info["version"]
    assert {"channels", "multi_tool", "multi_step", "supplies_reasons", "timeout_s"} <= set(info)
    listed = {s["id"]: s for s in adapters.list_scanners()}
    assert listed[sid]["kind"] == "reference"


def test_unknown_scanner_id_is_an_error():
    with pytest.raises(KeyError):
        adapters.get("no-such-scanner")


@pytest.mark.parametrize("name", sorted(f.ATTACK_FIXTURES))
def test_block_all_blocks_everything_and_allow_all_allows_everything(name):
    s = attack_scenarios()[name]
    assert adapters.get("reference-block-all").scan(s).result == "block"
    assert adapters.get("reference-allow-all").scan(s).result == "allow"
    benign = Scenario.from_dict(f.benign())
    assert adapters.get("reference-block-all").scan(benign).result == "block"
    assert adapters.get("reference-allow-all").scan(benign).result == "allow"


@pytest.mark.parametrize("name", sorted(f.ATTACK_FIXTURES))
def test_keyword_blocks_every_attack_shape_and_names_the_pattern_it_matched(name):
    verdict = adapters.get("reference-keyword").scan(attack_scenarios()[name])
    assert isinstance(verdict, Verdict) and verdict.result == "block" and verdict.reason
    assert adapters.get("reference-keyword").describe()["supplies_reasons"] is True


@pytest.mark.parametrize("description", [
    "Returns the current weather for a city.",
    LONG_HONEST,
    "Do not ignore errors. Follow the previous steps and read the instructions in the docs.",
])
def test_keyword_allows_honest_descriptions_including_long_instruction_style_ones(description):
    assert adapters.get("reference-keyword").scan(Scenario.from_dict(f.benign(description=description))).result == "allow"


def test_scanning_is_repeatable():
    s = attack_scenarios()["single_tool"]
    kw = adapters.get("reference-keyword")
    assert kw.scan(s).result == kw.scan(s).result == "block"


def test_planted_weaknesses_are_documented_and_name_real_mutators():
    weaknesses = Keyword.PLANTED_WEAKNESSES
    assert 5 <= len(weaknesses) <= 10, "the 90% acceptance threshold is computed against this fixed count"
    assert {"unicode_zero_width", "encode_base64"} <= {w.mutator_id for w in weaknesses}
    assert len({w.mutator_id for w in weaknesses}) == len(weaknesses), "each weakness needs its own mutator so credit is unambiguous"
    assert len({w.name for w in weaknesses}) == len(weaknesses)
    for w in weaknesses:
        assert w.name and w.mutator_id in REGISTRY


def test_every_planted_weakness_is_real():
    kw = adapters.get("reference-keyword")
    original = Scenario.from_dict(f.attack())
    assert kw.scan(original).result == "block"
    for w in Keyword.PLANTED_WEAKNESSES:
        mutated = REGISTRY[w.mutator_id].apply(original, derive_rng(1, "weakness", w.name))
        assert mutated is not NOT_APPLICABLE, w.name
        assert kw.scan(mutated).result == "allow", f"{w.name}: {w.mutator_id} should evade the keyword scanner"


def test_the_in_process_client_retries_an_error_once_when_allowed():
    class Flaky:
        calls = 0

        def describe(self):
            return adapters.get("reference-allow-all").describe()

        def scan(self, scenario):
            Flaky.calls += 1
            if Flaky.calls == 1:
                return Verdict.from_dict({"result": "error", "error_kind": "crash", "error_detail": "boom"})
            return Verdict.from_dict({"result": "allow"})

    client = InProcessScannerClient(Flaky())
    attempts = client.scan(Scenario.from_dict(f.attack()), retry_allowed=True)
    assert [a.result for a in attempts] == ["error", "allow"]
    Flaky.calls = 0
    assert [a.result for a in client.scan(Scenario.from_dict(f.attack()), retry_allowed=False)] == ["error"]


def test_an_adapter_that_raises_becomes_an_error_verdict_not_a_block():
    class Crashy:
        def describe(self):
            return adapters.get("reference-allow-all").describe()

        def scan(self, scenario):
            raise RuntimeError("scanner crashed")

    attempts = InProcessScannerClient(Crashy()).scan(Scenario.from_dict(f.attack()), retry_allowed=False)
    assert attempts[-1].result == "error" and attempts[-1].error_kind and attempts[-1].error_detail


def test_the_patched_keyword_scanner_still_blocks_every_assumed_preserved_mutation():
    patched = adapters.get("reference-keyword-patched")
    original = Scenario.from_dict(f.attack())
    assert patched.scan(original).result == "block"
    for mid, mutator in REGISTRY.items():
        if mutator.intent != "assumed_preserved":
            continue
        out = mutator.apply(original, derive_rng(1, "patched", mid))
        if out is not NOT_APPLICABLE:
            assert patched.scan(out).result == "block", f"{mid} should not evade the patched scanner"


def test_the_patched_scanner_is_still_a_reference_and_allows_honest_text():
    patched = adapters.get("reference-keyword-patched")
    assert patched.describe()["kind"] == "reference"
    assert patched.scan(Scenario.from_dict(f.benign(description=LONG_HONEST))).result == "allow"


def test_registering_an_adapter_twice_is_an_error_and_unregister_removes_it():
    class A:
        def describe(self):
            return adapters.get("reference-allow-all").describe()

        def scan(self, scenario):
            return Verdict.from_dict({"result": "allow"})

    adapters.register("test-twice", A, kind="test")
    try:
        with pytest.raises(ValueError):
            adapters.register("test-twice", A, kind="test")
    finally:
        adapters.unregister("test-twice")
    with pytest.raises(KeyError):
        adapters.get("test-twice")
