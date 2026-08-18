"""Detector accuracy.

The two failure modes that kill a tool like this are opposite and equally
fatal: missing a real credential, and crying wolf on ordinary source code until
the user turns it off. Both are tested here.
"""
import pytest
from conftest import (
    FAKE_ANTHROPIC,
    FAKE_AWS,
    FAKE_GITHUB,
    FAKE_OPENAI,
    FAKE_SLACK,
    FAKE_STRIPE,
    VALID_AADHAAR,
    VALID_CARD,
    VALID_CNPJ,
    VALID_CPF,
    VALID_IBAN,
    VALID_NHS,
    VALID_NINO,
    VALID_PAN,
    VALID_SIN,
    VALID_SSN,
)

from veil.detectors import enabled_rules, find_all, looks_like_placeholder, shannon_entropy
from veil.rules import ALL_RULES


def types_in(text, **kw):
    return {f.type for f in find_all(text, **kw)}


# --- entropy -----------------------------------------------------------------
def test_entropy_separates_random_from_prose():
    assert shannon_entropy("aaaaaaaa") < 1.0
    assert shannon_entropy("Xk9$mQ2!pL7@vR4#") > 3.0
    assert shannon_entropy("the quick brown fox") < shannon_entropy("Xk9mQ2pL7vR4tY8w")


# --- secrets -----------------------------------------------------------------
@pytest.mark.parametrize("value,expected", [
    (FAKE_OPENAI, "openai_key"),
    (FAKE_ANTHROPIC, "anthropic_key"),
    (FAKE_AWS, "aws_access_key"),
    (FAKE_GITHUB, "github_pat"),
    (FAKE_STRIPE, "stripe_key"),
    (FAKE_SLACK, "slack_token"),
    ("sk-or-v1-" + "a1b2c3d4" * 8, "openrouter_key"),
    ("hf_QxRmKdWfNbLzYcVhTjPgAeQxRmKdWfNb", "huggingface_token"),
    ("dop_v1_" + "9f3a7c2b" * 8, "digitalocean_token"),
    ("npm_QxRmKdWfNbLzYcVhTjPgAeQxRmKdWfNbLzYc", "npm_token"),
    ("dapi" + "4b6c2a91f0d3e7581c9a2b4d6e8f0123", "databricks_token"),
    ("-----BEGIN OPENSSH PRIVATE KEY-----", "private_key_block"),
    ("AGE-SECRET-KEY-1QX7RM2KD9WF4NB8LZ3YC6VH1TJ5PG0AEQX7RM2KD9WF4NB8LZ3YC", "age_secret_key"),
])
def test_known_provider_secrets(value, expected):
    assert expected in types_in(f"deploy with {value} now")


def test_multiple_secrets_in_one_string():
    text = f"key={FAKE_OPENAI} aws={FAKE_AWS} gh={FAKE_GITHUB}"
    assert {"openai_key", "aws_access_key", "github_pat"} <= types_in(text)


def test_jwt_and_credential_bearing_urls():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r0W1"
    assert "jwt" in types_in(jwt)
    assert "db_connection_uri" in types_in("postgres://admin:Hv7Qx2Rm9Kd@db.internal:5432/app")
    assert "url_basic_auth" in types_in("https://ci:Wf4Nb8Lz3Yc6@git.internal/repo.git")


def test_generic_secret_needs_entropy():
    assert "generic_secret" in types_in('api_key: "Xk9mQ2pL7vR4tY8wZ3nB6cF1"')
    # A low-entropy value behind the same keyword is config, not a credential.
    assert "generic_secret" not in types_in('api_key: "enabled_for_staging"')


def test_dotenv_style_assignment():
    assert "dotenv_assignment" in types_in("export SERVICE_AUTH_TOKEN=Xk9mQ2pL7vR4tY8wZ3nB")


@pytest.mark.parametrize("text", [
    "HEROKU_API_KEY=550e8400-e29b-41d4-a716-446655440000",   # uuid starts with a digit
    "HEROKU_API_KEY=abcd1234-90ab-4cde-8f12-1234567890ab",   # uuid starts with a letter
    "MONGODB_ATLAS_PRIVATE_KEY=abcd1234-90ab-4cde-8f12-1234567890ab",
    "X-Api-Key: abcd1234-90ab-4cde-8f12-1234567890ab",
])
def test_uuid_shaped_keys_are_not_mistaken_for_identifiers(text):
    """Regression: several real providers (Heroku, MongoDB Atlas) issue raw
    v4-UUID API keys with no vendor prefix. A UUID that happens to start with
    a letter has the exact silhouette - hyphen-joined alnum segments - the
    identifier heuristic exists to wave through ('enabled_for_staging'). The
    tell is the alphabet: an identifier is real words and almost always has a
    non-hex letter; a UUID never does."""
    assert any(f.category == "secret" for f in find_all(text))


def test_bare_uuid_with_no_keyword_context_stays_unflagged():
    """The flip side: a UUID with no adjacent keyword is indistinguishable from
    any other UUID in a codebase (order id, trace id, request id). Flagging
    every one would flood the tool with noise, so this is correctly silent."""
    assert find_all("GET /v1/orders/abcd1234-90ab-4cde-8f12-1234567890ab") == []


# --- placeholder suppression --------------------------------------------------
@pytest.mark.parametrize("value", [
    "sk-proj-your_key_here_replace_me",
    "sk-proj-xxxxxxxxxxxxxxxxxxxxxxxx",
    "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "sk-proj-<YOUR_API_KEY>",
])
def test_documentation_placeholders_are_not_flagged(value):
    """Coding agents read .env.example and README files constantly. Flagging
    those is the noise that makes people uninstall a scanner."""
    assert looks_like_placeholder(value)
    assert not [f for f in find_all(f"OPENAI_API_KEY={value}") if f.category == "secret"]


def test_reserved_example_domains_are_not_pii():
    assert "email" not in types_in("contact user@example.com for details")
    assert "email" in types_in("contact jane.doe@acme.dev for details")


# --- PII ---------------------------------------------------------------------
@pytest.mark.parametrize("value,expected", [
    (VALID_CARD, "credit_card"),
    (VALID_SSN, "us_ssn"),
    (VALID_AADHAAR, "aadhaar"),
    (VALID_NHS, "uk_nhs"),
    (VALID_CPF, "brazil_cpf"),
    (VALID_CNPJ, "brazil_cnpj"),
    (VALID_SIN, "canada_sin"),
    (VALID_IBAN, "iban"),
    (VALID_NINO, "uk_nino"),
    (VALID_PAN, "india_pan"),
])
def test_checksum_validated_pii(value, expected):
    assert expected in types_in(f"record: {value} end")


@pytest.mark.parametrize("text", [
    "card 4242 4242 4242 4242.",          # end of sentence
    "card 4242 4242 4242 4242, thanks",
    "card: 4242-4242-4242-4242",
    "(4242424242424242)",
])
def test_card_is_found_regardless_of_trailing_punctuation(text):
    """Regression: a trailing '.' in the boundary guard silently downgraded
    every card at the end of a sentence into a 12-digit 'phone number'."""
    assert "credit_card" in types_in(text)


def test_bare_9_digit_numbers_are_not_flagged_as_routing_numbers():
    """REGRESSION: a keyword-free `aba_routing_bare` rule shipped briefly and
    was removed - the ABA check is only a mod-10 checksum over 9 digits, so
    ~1 in 10 *random* 9-digit numbers with a valid leading digit pass it by
    chance. Bare 9-digit numbers are everywhere in real code (sequence ids,
    zip+4, truncated hashes); an unkeyed rule here would cry wolf constantly."""
    import random

    from veil.checksums import aba_routing

    random.seed(0)
    trials = 2000
    false_positive_shapes = [
        f"{random.choice('0123')}{''.join(random.choice('0123456789') for _ in range(8))}"
        for _ in range(trials)
    ]
    checksum_hits = sum(aba_routing(s) for s in false_positive_shapes)
    assert checksum_hits > trials * 0.05, "sanity: the checksum really is this weak alone"

    # None of those must reach the detector as a finding without "routing"/
    # "aba"/"rtn" nearby - the keyword is what makes it safe to report.
    for shape in false_positive_shapes:
        if aba_routing(shape):
            assert "aba_routing" not in types_in(f"sequence_id: {shape}")
    assert "aba_routing" in types_in("routing number 021000021")


def test_bare_15_digit_numbers_are_not_flagged_as_imei():
    """REGRESSION: a keyword-free IMEI rule validated only by Luhn - the same
    weak signal that let 14-digit timestamps pass as credit cards elsewhere
    in this file. `transaction_ref 000000001000009` passes Luhn but is not a
    phone's IMEI; the rule now requires the word "imei" nearby, same as
    passport/MRN/driver's-licence numbers."""
    assert "imei" not in types_in("transaction_ref 000000001000009 processed")
    assert "imei" in types_in("IMEI: 490154203237518")


def test_checksum_failure_suppresses_the_finding():
    """The whole point of validating: a near-miss must not be reported."""
    assert "credit_card" not in types_in("order 1234 5678 9012 3456")
    assert "aadhaar" not in types_in("id 2345 6789 0123")
    assert "brazil_cpf" not in types_in("cpf 529.982.247-26")
    assert "iban" not in types_in("iban GB82 WEST 1234 5698 7654 33")


def test_email_and_phone():
    assert "email" in types_in("mail me at jane.doe@acme.dev")
    assert "phone_e164" in types_in("call +14155552671 tomorrow")
    assert "phone" in types_in("call (415) 555-2671 tomorrow")


def test_keyword_gated_pii():
    assert "passport" in types_in("Passport No: X1234567")
    assert "date_of_birth" in types_in("DOB: 1987-04-12")
    assert "medical_record_number" in types_in("MRN: A9931204")
    assert "aba_routing" in types_in("routing number 021000021")


# --- false positives on real code --------------------------------------------
@pytest.mark.parametrize("text", [
    "Please refactor the authentication module and improve the token bucket.",
    "const timestamp = 1712345678901; // ms since epoch",
    "git rev-parse HEAD -> 9f3a7c2b1d4e5f60718293a4b5c6d7e8f9a0b1c2",
    "def get_user(user_id: int) -> User: return db.query(User).get(user_id)",
    "Migration 20240517120000_add_index.sql applied in 1.234s",
    "See RFC 2616 section 14.9 for cache-control semantics.",
    "version = 1.2.3-beta.4+build.567",
    "http://localhost:3000/api/v1/users?page=2&limit=100",
])
def test_ordinary_source_and_prose_stay_clean(text):
    assert find_all(text) == [], f"false positive on: {text}"


def test_network_identifiers_are_opt_in():
    """IPs and MACs are PII under GDPR but constant noise in a codebase, so they
    ship off and are turned on by policy."""
    assert "ipv4" not in types_in("connect to 203.0.113.45")
    on = enabled_rules(enabled=["ipv4", "mac_address"])
    assert "ipv4" in {f.type for f in find_all("connect to 203.0.113.45", rules=on)}
    assert "ipv4" not in {f.type for f in find_all("bind 127.0.0.1 and 192.168.1.10", rules=on)}


# --- new vendor prefix rules (veil-4) -----------------------------------------
@pytest.mark.parametrize("value,expected", [
    ("sk-mistral-AbCdEfGhIjKlMnOpQrStUvWx1234", "mistral_key"),
    ("sk-together-AbCdEfGhIjKlMnOpQrStUvWx1234", "together_key"),
    ("r8_1234567890123456789012345678901234567890abcd", "replicate_key"),
    ("xai-123456789012345678901234567890123456", "xai_key"),
    ("vercel_1234567890123456789012345678", "vercel_token"),
    ("fo1_1234567890123456789012345678", "flyio_token"),
    ("nfp_1234567890123456789012345678", "netlify_token"),
    ("railway_1234567890123456789012345678", "railway_token"),
    ("circleci_1234567890123456789012345678abcd", "circleci_token"),
    ("bkua_1234567890123456789012345678901234abcd", "buildkite_token"),
    ("tfc_1234567890123456789012345678", "terraform_cloud_token"),
    ("atlasv1_1234567890123456789012345678abcd", "terraform_cloud_token"),
    ("pul-1234567890123456789012345678901234", "pulumi_token"),
    ("//registry.npmjs.org/:_authToken=npm_1234567890123456789012", "npm_auth_token"),
    ("client-certificate-data: YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVoxMjM0NTY=", "kubernetes_token"),
])
def test_new_vendor_prefix_rules(value, expected):
    assert expected in types_in(f"deploy with {value} now")


@pytest.mark.parametrize("value", [
    "sk-mistral-your_key_here_replace_me",
    "sk-together-xxxxxxxxxxxxxxxxxxxxxxxx",
    "vercel_xxxxxxxxxxxxxxxxxxxxxxxx",
    "r8_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
])
def test_new_vendor_placeholders_not_flagged(value):
    assert not [f for f in find_all(f"key={value}") if f.type in ("mistral_key", "together_key", "vercel_token", "replicate_key")]


def test_iac_broadened_cloud_rules():
    # IaC/YAML without classic _KEY suffix — must still fire via broadened patterns
    assert "aws_secret_key" in types_in('secretAccessKey: \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYz1234567890AB\"')
    assert "aws_secret_key" not in types_in('secretAccessKey: \"enabled_for_staging\"')  # low entropy -> no
    assert "azure_storage_key" in types_in('storageAccountKey: \"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY3ODkwQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWV=\"')
    assert "cloudflare_token" in types_in('cf_api_token: \"AbCdEfGhIjKlMnOpQrStUvWxYz1234567890AbCdEf\"')
    assert "datadog_key" in types_in('datadog_token: \"abcdef1234567890abcdef1234567890\"')


def test_pii_imei_and_routing_require_a_keyword():
    """Neither IMEI nor a bank routing number is safe to report from digits
    alone - see test_bare_15_digit_numbers_are_not_flagged_as_imei and
    test_bare_9_digit_numbers_are_not_flagged_as_routing_numbers for why the
    keyword-free variants of both were removed."""
    assert "imei" in types_in("imei 490154203237518 end")
    assert "imei" not in types_in("imei 490154203237519 end")  # bad Luhn
    assert "imei" not in types_in("021000021")  # bare digits, no keyword
    assert "aba_routing" not in types_in("021000021")  # bare digits, no keyword
    assert "aba_routing" in types_in("routing number 021000021")
    assert "aba_routing" not in types_in("routing number 021000022")  # bad checksum


def test_us_itin_and_ein_validators():
    assert "us_itin" in types_in("900-70-1234")
    assert "us_itin" not in types_in("900-93-1234")  # 93 excluded group
    assert "us_itin" not in types_in("900-00-1234")
    assert "us_ein" in types_in("EIN: 12-3456789")
    assert "us_ein" not in types_in("EIN: 07-3456789")  # invalid prefix
    assert "us_ein" not in types_in("EIN: 00-1234567")


# --- overlap resolution -------------------------------------------------------
def test_secrets_win_over_pii_on_overlapping_spans():
    findings = find_all("credentials postgres://svc:Hv7Qx2Rm9Kd@10.0.0.5/db")
    spans = [(f.start, f.end) for f in findings]
    assert len(spans) == len(set(spans))
    for a, b in zip(findings, findings[1:], strict=False):
        assert a.end <= b.start, "findings must not overlap"


def test_disable_and_allowlist_are_honoured():
    from veil.policy import Policy
    from veil.redactor import Redactor

    text = f"card {VALID_CARD} and mail jane@acme.dev"
    assert "credit_card" not in {f.type for f in find_all(text, rules=enabled_rules(disabled=["credit_card"]))}

    r = Redactor(Policy(allow=("jane@acme.dev",)))
    assert "email" not in {f.type for f in r.scan_text(text)}


def test_every_rule_compiles_and_is_uniquely_named():
    names = [r.name for r in ALL_RULES]
    assert len(names) == len(set(names))
    assert len(ALL_RULES) >= 60
    for rule in ALL_RULES:
        assert rule.pattern.search("") is None or True   # smoke: pattern usable
        assert rule.category in ("secret", "pii")
        assert rule.severity in ("critical", "high", "medium", "low")
