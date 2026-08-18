"""
The detection catalog.

Two families, and the split is deliberate:

  * SECRET_RULES  - credentials. Almost every one has a vendor-assigned prefix
                    (``sk-ant-``, ``ghp_``, ``AKIA``), which is why regex wins
                    here and a classifier does not: the format *is* the ground
                    truth. Anything without a prefix is entropy-gated.
  * PII_RULES     - personal data. Shape is never enough for numeric ids, so
                    every numeric rule is gated behind its real check-digit
                    algorithm in :mod:`veil.checksums`.

Fields on a Rule:
  name        stable id, used in config/policy/stats  (e.g. "aadhaar")
  category    "secret" | "pii"
  pattern     compiled regex; group ``group`` is the value that gets replaced
  validator   optional callable(str) -> bool, run before the match is accepted
  min_entropy optional Shannon-entropy floor for the captured value
  severity    "critical" | "high" | "medium" | "low"
  label       human text for the dashboard / CLI
  default_on  rules that are noisy inside source code ship disabled
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

from . import checksums as ck


@dataclass(frozen=True)
class Rule:
    name: str
    category: str
    pattern: re.Pattern
    label: str
    severity: str = "high"
    validator: Callable[[str], bool] | None = None
    group: int = 0
    min_entropy: float | None = None
    default_on: bool = True
    tags: tuple[str, ...] = field(default_factory=tuple)


def _r(pattern: str, flags: int = 0) -> re.Pattern:
    return re.compile(pattern, flags)


# `api_key = enabled_for_staging` is configuration, not a credential. Entropy
# alone does not separate the two (a long snake_case identifier clears 3.4
# bits/char comfortably), so the keyword-gated rules also reject values shaped
# like an identifier: letters/digits joined by "_" or "-".
#
# That shape is ambiguous, though - a v4 UUID has exactly the same silhouette
# ("abcd1234-90ab-4cde-8f12-1234567890ab"), and several real providers issue
# UUID-format API keys with no distinguishing prefix (Heroku, MongoDB Atlas).
# The tell is the alphabet: an identifier is words ("enabled", "staging"),
# which almost always contains a vowel; a hex-only value never does. So a
# hyphenated value is only waved through as "just an identifier" when it has
# at least one non-hex letter (g-z minus hex, or a vowel) - otherwise it is
# treated as a possible secret and left to the entropy gate.
_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:[_\-][A-Za-z0-9]+)+$")
_HAS_NON_HEX_LETTER = re.compile(r"[g-zG-Z]")


def _not_identifier(value: str) -> bool:
    if not _IDENTIFIER.match(value):
        return True
    # Matches the identifier shape; only actually harmless if it contains a
    # letter hex can't produce (g-z), the tell for a real word like "staging".
    # Pure hex ("abcd1234-90ab-...") is a candidate secret, not an identifier.
    return not _HAS_NON_HEX_LETTER.search(value)


# =============================================================================
# Secrets
# =============================================================================
SECRET_RULES: list[Rule] = [
    # --- model providers (the ones an AI coding tool is most likely to see) ---
    Rule("anthropic_key", "secret", _r(r"\bsk-ant-(?:api|oat|ort|sid)\d{2}-[A-Za-z0-9_\-]{80,120}\b"),
         "Anthropic API key", "critical", tags=("ai",)),
    Rule("anthropic_key_short", "secret", _r(r"\bsk-ant-[A-Za-z0-9_\-]{24,}"),
         "Anthropic API key", "critical", tags=("ai",)),
    Rule("openai_key", "secret", _r(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}"),
         "OpenAI API key", "critical", tags=("ai",)),
    Rule("openai_key_legacy", "secret", _r(r"\bsk-[A-Za-z0-9]{32,}\b"),
         "OpenAI API key (legacy)", "critical", tags=("ai",)),
    Rule("openrouter_key", "secret", _r(r"\bsk-or-v1-[0-9a-f]{64}\b"),
         "OpenRouter API key", "critical", tags=("ai",)),
    Rule("groq_key", "secret", _r(r"\bgsk_[A-Za-z0-9]{40,}\b"), "Groq API key", "critical", tags=("ai",)),
    Rule("huggingface_token", "secret", _r(r"\bhf_[A-Za-z0-9]{30,}\b"), "Hugging Face token", "high", tags=("ai",)),
    Rule("google_api_key", "secret", _r(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API key", "critical"),
    Rule("perplexity_key", "secret", _r(r"\bpplx-[A-Za-z0-9]{32,}\b"), "Perplexity API key", "high", tags=("ai",)),
    Rule("cohere_key", "secret", _r(r"(?i)\bcohere[_\-]?(?:api[_\-]?)?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9]{40})\b"),
         "Cohere API key", "high", group=1, tags=("ai",)),

    # --- cloud ---
    Rule("aws_access_key", "secret", _r(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
         "AWS access key id", "critical", tags=("cloud",)),
    Rule("aws_secret_key", "secret",
         _r(r"(?i)(?:aws[_\-]?(?:secret|sec)[_\-]?(?:access[_\-]?)?key|secret[_\-]?access[_\-]?key)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})"),
         "AWS secret access key", "critical", group=1, min_entropy=3.5, tags=("cloud",)),
    Rule("aws_session_token", "secret", _r(r"\bFwoG[A-Za-z0-9/+=]{50,}"), "AWS session token", "high", tags=("cloud",)),
    Rule("gcp_service_account", "secret", _r(r"\"type\"\s*:\s*\"service_account\""),
         "GCP service-account JSON", "critical", tags=("cloud",)),
    Rule("gcp_oauth_client", "secret", _r(r"\b\d+-[a-z0-9_]{32}\.apps\.googleusercontent\.com\b"),
         "Google OAuth client id", "medium", tags=("cloud",)),
    Rule("azure_storage_key", "secret",
         _r(r"(?i)(?:AccountKey|SharedAccessSignature|storage[_-]?account[_-]?key|azure[_-]?storage[_-]?key)\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40,})"),
         "Azure storage key", "critical", group=1, min_entropy=3.5, tags=("cloud",)),
    Rule("digitalocean_token", "secret", _r(r"\bdop_v1_[a-f0-9]{64}\b"), "DigitalOcean token", "critical",
         tags=("cloud",)),
    Rule("cloudflare_token", "secret",
         _r(r"(?i)(?:cloudflare[_\-]?(?:api[_\-]?)?token|cf[_-]?api[_-]?token)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{40})"),
         "Cloudflare API token", "critical", group=1, min_entropy=3.5, tags=("cloud",)),

    # --- source control / package registries ---
    Rule("github_pat", "secret", _r(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
         "GitHub token", "critical", tags=("scm",)),
    Rule("github_fine_pat", "secret", _r(r"\bgithub_pat_[A-Za-z0-9_]{80,}\b"),
         "GitHub fine-grained PAT", "critical", tags=("scm",)),
    Rule("gitlab_pat", "secret", _r(r"\b(?:glpat|glptt|gldt|glsoat|glrt)-[A-Za-z0-9_\-]{20,}\b"),
         "GitLab token", "critical", tags=("scm",)),
    Rule("npm_token", "secret", _r(r"\bnpm_[A-Za-z0-9]{36}\b"), "npm token", "critical", tags=("registry",)),
    Rule("pypi_token", "secret", _r(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}"), "PyPI token", "critical",
         tags=("registry",)),
    Rule("docker_pat", "secret", _r(r"\bdckr_pat_[A-Za-z0-9_\-]{20,}\b"), "Docker Hub PAT", "critical",
         tags=("registry",)),
    Rule("crates_token", "secret", _r(r"\bcio[A-Za-z0-9]{32}\b"), "crates.io token", "high", tags=("registry",)),

    # --- SaaS ---
    Rule("stripe_key", "secret", _r(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b"), "Stripe secret key", "critical"),
    Rule("stripe_webhook", "secret", _r(r"\bwhsec_[A-Za-z0-9]{32,}\b"), "Stripe webhook secret", "high"),
    Rule("slack_token", "secret", _r(r"\bxox[baprse]-[0-9A-Za-z\-]{10,}\b"), "Slack token", "critical"),
    Rule("slack_webhook", "secret", _r(r"https://hooks\.slack\.com/services/T[A-Za-z0-9_/\-]{20,}"),
         "Slack webhook URL", "high"),
    Rule("discord_token", "secret", _r(r"\b[MNO][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,}\b"),
         "Discord bot token", "critical"),
    Rule("telegram_token", "secret", _r(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{32,}\b"), "Telegram bot token", "high"),
    Rule("sendgrid_key", "secret", _r(r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{40,}\b"),
         "SendGrid API key", "critical"),
    Rule("mailgun_key", "secret", _r(r"\bkey-[0-9a-f]{32}\b"), "Mailgun API key", "high"),
    Rule("mailchimp_key", "secret", _r(r"\b[0-9a-f]{32}-us\d{1,2}\b"), "Mailchimp API key", "high"),
    Rule("twilio_api_key", "secret", _r(r"\bSK[0-9a-fA-F]{32}\b"), "Twilio API key", "critical"),
    Rule("twilio_account_sid", "secret", _r(r"\bAC[0-9a-fA-F]{32}\b"), "Twilio account SID", "medium"),
    Rule("shopify_token", "secret", _r(r"\bshp(?:at|ss|ca|pa)_[0-9a-fA-F]{32}\b"), "Shopify token", "critical"),
    Rule("square_token", "secret", _r(r"\b(?:sq0atp|sq0csp)-[A-Za-z0-9_\-]{22,}\b"), "Square token", "critical"),
    Rule("atlassian_token", "secret", _r(r"\bATATT3[A-Za-z0-9_\-=]{100,}\b"), "Atlassian API token", "critical"),
    Rule("linear_key", "secret", _r(r"\blin_api_[A-Za-z0-9]{32,}\b"), "Linear API key", "high"),
    Rule("notion_token", "secret", _r(r"\b(?:secret_|ntn_)[A-Za-z0-9]{35,}\b"), "Notion token", "high"),
    Rule("figma_token", "secret", _r(r"\bfigd_[A-Za-z0-9_\-]{40,}\b"), "Figma token", "high"),
    Rule("postman_key", "secret", _r(r"\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b"), "Postman API key", "high"),
    Rule("newrelic_key", "secret", _r(r"\bNR(?:AK|JS|AA|II|IQ)-[A-Za-z0-9]{27}\b"), "New Relic key", "high"),
    Rule("datadog_key", "secret",
         _r(r"(?i)(?:(?:datadog|dd)[_\-]?(?:api|app)[_\-]?key|datadog[_\-]?token)[\"']?\s*[:=]\s*[\"']?([a-f0-9]{32,40})\b"),
         "Datadog API key", "high", group=1),
    Rule("sentry_dsn", "secret", _r(r"https://[0-9a-f]{32}@[A-Za-z0-9.\-]+/\d+"), "Sentry DSN", "medium"),
    Rule("databricks_token", "secret", _r(r"\bdapi[0-9a-f]{32}\b"), "Databricks token", "critical"),
    Rule("planetscale_token", "secret", _r(r"\bpscale_(?:tkn|pw|oauth)_[A-Za-z0-9_\-\.]{32,}\b"),
         "PlanetScale token", "critical"),
    Rule("supabase_key", "secret", _r(r"\bsbp_[a-f0-9]{40}\b"), "Supabase service key", "critical"),

    # --- newer AI / cloud / CI vendors (prefix-gated, no entropy fallback) ---
    Rule("mistral_key", "secret", _r(r"\bsk-mistral-[A-Za-z0-9]{20,}\b"), "Mistral API key", "critical", tags=("ai",)),
    Rule("together_key", "secret", _r(r"\bsk-together-[A-Za-z0-9]{20,}\b"), "Together AI API key", "critical", tags=("ai",)),
    Rule("replicate_key", "secret", _r(r"\br8_[A-Za-z0-9]{36,}\b"), "Replicate API token", "critical", tags=("ai",)),
    Rule("xai_key", "secret", _r(r"\bxai-[A-Za-z0-9]{32,}\b"), "xAI API key", "critical", tags=("ai",)),
    Rule("vercel_token", "secret", _r(r"\bvercel_[A-Za-z0-9]{20,}\b"), "Vercel token", "critical", tags=("cloud",)),
    Rule("flyio_token", "secret", _r(r"\bfo1_[A-Za-z0-9]{20,}\b"), "Fly.io API token", "critical", tags=("cloud",)),
    Rule("netlify_token", "secret", _r(r"\bnfp_[A-Za-z0-9]{20,}\b"), "Netlify personal access token", "critical", tags=("cloud",)),
    Rule("railway_token", "secret", _r(r"\brailway_[A-Za-z0-9]{20,}\b"), "Railway API token", "critical", tags=("cloud",)),
    Rule("circleci_token", "secret", _r(r"\bcircleci_[A-Za-z0-9_\-]{20,}\b"), "CircleCI token", "critical", tags=("ci",)),
    Rule("buildkite_token", "secret", _r(r"\bbkua_[A-Za-z0-9]{30,}\b"), "Buildkite agent token", "critical", tags=("ci",)),
    Rule("terraform_cloud_token", "secret", _r(r"\b(?:tfc|atlasv1)_[A-Za-z0-9]{20,}\b"), "Terraform Cloud token", "critical", tags=("cloud", "iac")),
    Rule("pulumi_token", "secret", _r(r"\bpul-[A-Za-z0-9]{30,}\b"), "Pulumi access token", "critical", tags=("cloud", "iac")),
    Rule("npm_auth_token", "secret",
         _r(r"//[^:\s]+/:_authToken\s*=\s*([A-Za-z0-9_\-]{20,})"),
         "npm _authToken", "critical", group=1, tags=("registry",)),
    Rule("kubernetes_token", "secret",
         _r(r"(?i)(?:client-certificate-data|client-key-data|kubernetes[_-]?token)\s*[:=]\s*[\"']?([A-Za-z0-9+/=]{40,})"),
         "Kubernetes client certificate/token", "critical", group=1, min_entropy=3.5, tags=("k8s",)),

    # --- key material & transport credentials ---
    Rule("private_key_block", "secret",
         _r(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
         "Private key block", "critical", tags=("key",)),
    Rule("age_secret_key", "secret", _r(r"\bAGE-SECRET-KEY-1[0-9A-Z]{50,}\b"), "age secret key", "critical",
         tags=("key",)),
    Rule("pkcs12_password", "secret", _r(r"(?i)(?:keystore|truststore|pkcs12)[_\-]?pass(?:word|phrase)?\s*[:=]\s*[\"']?([^\s\"']{8,})"),
         "Keystore password", "high", group=1, min_entropy=2.5, tags=("key",)),
    Rule("jwt", "secret",
         _r(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
         "JSON Web Token", "high", tags=("token",)),
    Rule("bearer_token", "secret", _r(r"(?i)\b(?:bearer|authorization:\s*bearer)\s+([A-Za-z0-9_\-\.=+/]{20,})"),
         "Bearer token", "high", group=1, min_entropy=3.0, tags=("token",)),
    Rule("basic_auth_header", "secret", _r(r"(?i)\bbasic\s+([A-Za-z0-9+/=]{16,})"),
         "Basic auth credential", "high", group=1, min_entropy=3.0, tags=("token",)),
    # Order matters inside a family: the most specific rule must come first, so
    # that when two rules claim the identical span the specific one is reported.
    Rule("db_connection_uri", "secret",
         _r(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|mssql|clickhouse)://"
            r"[^\s:/@]+:([^\s:/@]{4,})@[^\s]+"),
         "Database connection password", "critical", group=1, tags=("db",)),
    Rule("url_basic_auth", "secret",
         _r(r"\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:([^\s:/@]{4,})@[^\s/]+"),
         "Credential embedded in URL", "critical", group=1, tags=("token",)),

    # --- last resort: keyword + high entropy ---
    Rule("dotenv_assignment", "secret",
         _r(r"(?m)^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}_(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)\s*=\s*"
            r"[\"']?([^\s\"'#]{12,})"),
         "Credential in .env assignment", "high", group=1, min_entropy=3.0,
         validator=_not_identifier, tags=("generic",)),
    Rule("generic_secret", "secret",
         _r(r"(?i)(?:api[_\-]?key|apikey|secret[_\-]?key|client[_\-]?secret|access[_\-]?token|"
            r"auth[_\-]?token|refresh[_\-]?token|private[_\-]?key|passwd|password|pwd|credential)"
            r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=_\-\.]{16,})"),
         "High-entropy credential", "high", group=1, min_entropy=3.4,
         validator=_not_identifier, tags=("generic",)),
]

# =============================================================================
# PII
# =============================================================================
PII_RULES: list[Rule] = [
    Rule("email", "pii", _r(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b"),
         "Email address", "medium", tags=("contact",)),

    # Phone: require an international prefix or real separators. Bare 10-digit
    # runs are far more often ids/timestamps than phone numbers in source code.
    Rule("phone", "pii",
         _r(r"(?<![\w.\-])(?:\+\d{1,3}[\s.\-]?)?(?:\(\d{2,4}\)[\s.\-]?|\d{2,4}[\s.\-])\d{2,4}[\s.\-]\d{2,4}"
            r"(?:[\s.\-]\d{2,4})?(?![\w.\-])"),
         "Phone number", "medium", validator=lambda s: 7 <= sum(c.isdigit() for c in s) <= 15,
         tags=("contact",)),
    Rule("phone_e164", "pii", _r(r"(?<![\w.\-+])\+[1-9]\d{9,14}(?![\w.\-])"),
         "Phone number (E.164)", "medium", tags=("contact",)),

    # --- government identifiers, every one checksum- or structure-validated ---
    Rule("us_ssn", "pii", _r(r"\b\d{3}-\d{2}-\d{4}\b"), "US Social Security number", "critical",
         validator=ck.us_ssn, tags=("gov", "us")),
    Rule("us_itin", "pii", _r(r"\b9\d{2}-(?:5\d|6[0-5]|7\d|8[0-8]|9[0-2]|9[4-9])-\d{4}\b"),
         "US ITIN", "critical", validator=ck.us_itin, tags=("gov", "us")),
    Rule("us_ein", "pii", _r(r"(?i)\bEIN[\s:#]*(\d{2}-\d{7})\b"), "US EIN", "high", group=1, validator=ck.us_ein, tags=("gov", "us")),
    Rule("imei", "pii", _r(r"(?i)\bimei\s*(?:no|number|#)?\s*[:#]?\s*(\d{15})\b"), "IMEI",
         "high", group=1, validator=ck.imei, tags=("device",)),
    # No bare (keyword-free) IMEI rule for the same reason: Luhn alone
    # accepts ~1 in 10 arbitrary 15-digit numbers (timestamps, order refs,
    # transaction ids), and an IMEI additionally needs a real TAC (device
    # manufacturer code) to mean anything - a database Veil does not carry.
    Rule("aadhaar", "pii", _r(r"(?<!\d)[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}(?!\d)"),
         "India Aadhaar number", "critical", validator=ck.aadhaar, tags=("gov", "in")),
    Rule("india_pan", "pii", _r(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "India PAN", "high",
         validator=ck.india_pan, tags=("gov", "in")),
    Rule("uk_nino", "pii", _r(r"\b[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b"),
         "UK National Insurance number", "critical", validator=ck.uk_nino, tags=("gov", "uk")),
    Rule("uk_nhs", "pii", _r(r"(?<!\d)\d{3}[\s\-]?\d{3}[\s\-]?\d{4}(?!\d)"), "UK NHS number", "critical",
         validator=ck.nhs_number, tags=("gov", "uk", "health")),
    Rule("canada_sin", "pii", _r(r"(?<!\d)\d{3}[\s\-]\d{3}[\s\-]\d{3}(?!\d)"), "Canada SIN", "critical",
         validator=ck.canada_sin, tags=("gov", "ca")),
    Rule("brazil_cpf", "pii", _r(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)"), "Brazil CPF", "critical",
         validator=ck.cpf, tags=("gov", "br")),
    Rule("brazil_cnpj", "pii", _r(r"(?<!\d)\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}(?!\d)"), "Brazil CNPJ", "high",
         validator=ck.cnpj, tags=("gov", "br")),
    Rule("passport", "pii",
         _r(r"(?i)\bpassport(?:\s*(?:no|number|#))?\s*[:#]?\s*([A-Z0-9]{6,9})\b"),
         "Passport number", "critical", group=1, tags=("gov",)),  # veil:allow (the rule's own label matches its pattern)
    Rule("drivers_license", "pii",
         _r(r"(?i)\b(?:driver'?s?[\s\-]?licen[cs]e|DL)\s*(?:no|number|#)?\s*[:#]?\s*([A-Z0-9\-]{6,15})\b"),
         "Driver's licence number", "high", group=1, tags=("gov",)),  # veil:allow (the rule's own label matches its pattern)

    # --- financial ---
    # The trailing guard excludes digits and dashes but NOT ".", because a card
    # at the end of a sentence ("...4242 4242 4242 4242.") must still match. A
    # leading "." is still disqualifying, so decimals do not sneak in, and the
    # issuer-range check in checksums.credit_card catches whatever does.
    Rule("credit_card", "pii", _r(r"(?<![\d.\-])(?:\d[ \-]?){12,18}\d(?![\d\-])"), "Payment card number", "critical",
         validator=ck.credit_card, tags=("finance",)),
    Rule("iban", "pii", _r(r"\b[A-Z]{2}\d{2}[\s]?(?:[A-Z0-9]{4}[\s]?){2,7}[A-Z0-9]{1,4}\b"), "IBAN", "critical",
         validator=ck.iban, tags=("finance",)),
    Rule("aba_routing", "pii", _r(r"(?i)\b(?:routing|aba|rtn)(?:\s*(?:no|number|#))?\s*[:#]?\s*(\d{9})\b"),
         "US bank routing number", "high", group=1, validator=ck.aba_routing, tags=("finance",)),
    # A "bare" (keyword-free) variant was tried and removed: the ABA check is
    # only a mod-10 checksum over 9 digits, so ~1 in 10 *random* 9-digit
    # numbers with a valid leading digit pass it by chance (measured:
    # tests/test_detectors.py::test_bare_9_digit_numbers_are_not_flagged_as_routing_numbers).
    # Bare 9-digit numbers are everywhere in real code - sequence ids, zip+4,
    # truncated hashes - so an unkeyed rule here would cry wolf on ~4% of
    # arbitrary numeric literals. Same reasoning the bare-UUID case already
    # uses: shape + a weak checksum is not enough without *some* context.
    Rule("swift_bic", "pii", _r(r"(?i)\b(?:swift|bic)\s*[:#]?\s*([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)\b"),
         "SWIFT/BIC code", "medium", group=1, tags=("finance",)),
    Rule("btc_address", "pii", _r(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
         "Bitcoin address", "medium", tags=("crypto",)),
    Rule("eth_address", "pii", _r(r"\b0x[a-fA-F0-9]{40}\b"), "Ethereum address", "medium", tags=("crypto",)),

    # --- health / identity context ---
    Rule("date_of_birth", "pii",
         _r(r"(?i)\b(?:d\.?o\.?b\.?|date\s+of\s+birth|birth\s*date|born\s+on)\s*[:\-]?\s*"
            r"(\d{1,4}[\-/.]\d{1,2}[\-/.]\d{1,4}|[A-Z][a-z]+\s+\d{1,2},?\s+\d{4})"),
         "Date of birth", "high", group=1, tags=("identity",)),
    Rule("medical_record_number", "pii",
         _r(r"(?i)\b(?:mrn|medical\s+record(?:\s+(?:no|number|#))?)\s*[:#]?\s*([A-Z0-9\-]{5,15})\b"),
         "Medical record number", "critical", group=1, tags=("health",)),  # veil:allow (the rule's own label matches its pattern)

    # --- network identity: real PII under GDPR, but noisy in code -> opt-in ---
    Rule("ipv4", "pii",
         _r(r"(?<![\w.])(?!(?:10|127)\.)(?!192\.168\.)(?!172\.(?:1[6-9]|2\d|3[01])\.)(?!0\.)(?!169\.254\.)"
            r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w.])"),
         "Public IPv4 address", "low", default_on=False, tags=("network",)),
    Rule("ipv6", "pii", _r(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"), "IPv6 address", "low",
         default_on=False, tags=("network",)),
    Rule("mac_address", "pii", _r(r"\b(?:[0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}\b"), "MAC address", "low",
         default_on=False, tags=("network",)),
]

ALL_RULES: list[Rule] = SECRET_RULES + PII_RULES
RULES_BY_NAME: dict[str, Rule] = {r.name: r for r in ALL_RULES}

# Names/addresses/company affiliation are genuinely out of reach for regex; they
# need an on-device NER pass. Veil exposes that as a pluggable stage rather than
# pretending a pattern can do it. See veil/semantic.py.
SEMANTIC_ONLY = (
    "person_name", "street_address", "employer", "proprietary_context",
)
