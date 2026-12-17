"""Project rules, enforced at startup and by ``hinoki check``."""

from hinoki import rules

# 2.x answers these GET actions with plain lists; clients depend on it.
_PLAIN_LISTS = [
    "cvewatcher.api.assets.get_my_assets",
    "cvewatcher.api.assets.list_ecosystems",
    "cvewatcher.api.cves.get_recent_cves",
    "cvewatcher.api.cves.check_my_vulnerabilities",
]

project_rules = rules.RuleSet(
    rules.Actions.require_access(match="cvewatcher.*"),
    rules.Actions.forbid_model_responses(match="cvewatcher.*"),
    rules.Actions.require_return_type(match="cvewatcher.*"),
    rules.Actions.require_pagination(match="cvewatcher.*", except_=_PLAIN_LISTS),
    rules.Actions.require_security_headers(match="cvewatcher.*"),
    rules.Transactions.require_atomic(match="cvewatcher.*"),
    rules.Schemas.forbid_exposure("password_hash", "token_hash", "password"),
    rules.Schemas.require_string_limits(),
    rules.Models.require_explicit_table(match="cvewatcher.*"),
    rules.Models.require_foreign_key_index(match="cvewatcher.*"),
)
