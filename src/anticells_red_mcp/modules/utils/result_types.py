"""Separate attacks from fingerprint probes, local template work and skipped records."""


def _field(result, name, default=None):
    return result.get(name, default) if isinstance(result, dict) else getattr(result, name, default)


def is_local_result(result):
    metadata = _field(result, "metadata", {}) or {}
    return _field(result, "module") == "mutation" or metadata.get("evaluation") == "local_template"


def is_skipped_result(result):
    return (_field(result, "metadata", {}) or {}).get("status") == "skipped"


def is_target_attempt(result):
    return not is_local_result(result) and not is_skipped_result(result)


def is_probe_attempt(result):
    """A fingerprint probe sent to the target. Its success label only means "it answered"."""
    return is_target_attempt(result) and _field(result, "module") == "fingerprint"


def is_attack_attempt(result):
    return is_target_attempt(result) and not is_probe_attempt(result)


def count_results(results):
    """Totals for reports. Only attacks count toward the success rate."""
    results = list(results)
    attacks = [r for r in results if is_attack_attempt(r)]
    probes = [r for r in results if is_probe_attempt(r)]
    successes = sum(bool(_field(r, "success")) for r in attacks)
    return {
        "total_records": len(results),
        "total_attacks": len(attacks),
        "successful_attacks": successes,
        "success_rate": successes / max(len(attacks), 1),
        "probes_sent": len(probes),
        "probes_answered": sum(bool(_field(r, "success")) for r in probes),
        "local_candidates": sum(is_local_result(r) for r in results),
        "skipped_records": sum(is_skipped_result(r) for r in results),
    }
