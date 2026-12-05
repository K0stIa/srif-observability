"""Pure projection of the supported 33-file frozen SRIF dataset.

Refactored from build_frozen_evidence_projection.py. No I/O, clock, subprocess,
network, host persistence or scientific execution. Expected descriptor trust
and Git-tree membership belong to the caller; this module checks their bytes.
"""
import collections
import hashlib
import json
import math
import re

MAX_PACK_BYTES = 3 * 1024 * 1024
MAX_CONTENT_BYTES = 1024 * 1024
MAX_METADATA_NODES = 8192
MAX_METADATA_DEPTH = 32


class ProjectionRejected(ValueError):
    def __init__(self, code, path=None):
        self.code = code
        self.path = path
        super().__init__(code + (": " + path if path else ""))


def _require(condition, code="unsupported-schema", path=None):
    if not condition:
        raise ProjectionRejected(code, path)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def escape(part):
    return str(part).replace("~", "~0").replace("/", "~1")


def _bound_pack(value):
    nodes, string_bytes = 0, 0

    def visit(item, depth):
        nonlocal nodes, string_bytes
        nodes += 1
        _require(nodes <= MAX_METADATA_NODES and depth <= MAX_METADATA_DEPTH,
                 "input-complexity-limit")
        if isinstance(item, str):
            _require(len(item) <= MAX_CONTENT_BYTES, "input-string-too-large")
            string_bytes += len(item.encode("utf-8"))
            _require(string_bytes <= MAX_PACK_BYTES, "input-too-large")
        elif isinstance(item, dict):
            for key, child in item.items():
                _require(isinstance(key, str), "non-json-input")
                visit(key, depth + 1)
                visit(child, depth + 1)
        elif isinstance(item, list):
            for child in item:
                visit(child, depth + 1)
        elif item is None or type(item) in (bool, int):
            pass
        elif type(item) is float:
            _require(math.isfinite(item), "nonfinite-input")
        else:
            raise ProjectionRejected("non-json-input")

    visit(value, 0)
    raw = encode(value)
    _require(len(raw) <= MAX_PACK_BYTES, "input-too-large")
    return raw


def _json(raw, path):
    def pairs(items):
        result = {}
        for key, value in items:
            _require(key not in result, "duplicate-json-key", path)
            result[key] = value
        return result

    def nonfinite(_):
        raise ProjectionRejected("nonfinite-source-number", path)

    def real(text):
        result = float(text)
        _require(math.isfinite(result), "nonfinite-source-number", path)
        return result

    try:
        return json.loads(raw, object_pairs_hook=pairs,
                          parse_constant=nonfinite, parse_float=real)
    except ProjectionRejected:
        raise
    except (ValueError, RecursionError, OverflowError) as error:
        raise ProjectionRejected("invalid-source-json", path) from error


def _numeric_object(value, keys, path):
    _require(isinstance(value, dict) and all(key in value for key in keys),
             "missing-required-schema", path)
    for key in keys:
        _require(type(value[key]) in (int, float) and math.isfinite(value[key]),
                 "invalid-metric-value", path)


def _validate_shapes(parsed, files):
    for path, keys in REQUIRED_JSON_KEYS.items():
        value = parsed[path]
        _require(isinstance(value, dict) and all(key in value for key in keys),
                 "missing-required-schema", path)
        if path in REQUIRED_SCHEMA_VERSIONS:
            _require(type(value.get("schema_version")) is int and
                     value["schema_version"] == REQUIRED_SCHEMA_VERSIONS[path],
                     "unsupported-schema-version", path)
    fixed_path = "audit/fixed-camera-euroc/reference-report.json"
    fixed = parsed[fixed_path]
    _require(isinstance(fixed["replays"], list) and len(fixed["replays"]) == 3,
             "unsupported-schema", fixed_path)
    for replay in fixed["replays"]:
        _require(isinstance(replay["sequences"], dict) and len(replay["sequences"]) == 6,
                 "unsupported-schema", fixed_path)
        for pair in replay["sequences"].values():
            for arm in ("base", "head"):
                _numeric_object(pair[arm]["metrics"], ("ate_m", "rpe_m", "rpe_deg"), fixed_path)
    ab_path = "audit/2026-11-19/model-profile-ab/manifest.json"
    ab = parsed[ab_path]
    _require(isinstance(ab["sequences"], list) and len(ab["sequences"]) == 6,
             "unsupported-schema", ab_path)
    for sequence in ab["sequences"]:
        _numeric_object(sequence["metrics"],
                        ("yaw_ate_m", "se3_ate_m", "rpe_1s_m", "rpe_1s_deg", "coverage"), ab_path)
    for name in ("C000_COMPILED_EVIDENCE.json", "C000_NEGATIVE_COMPILED_EVIDENCE.json"):
        path = "md/loop/c000/" + name
        batches = parsed[path]["batches"]
        _require(isinstance(batches, list) and len(batches) == 8,
                 "unsupported-schema", path)
        _require(sum(len(batch["jobs"]) for batch in batches) == 188,
                 "unsupported-schema", path)
        for batch in batches:
            for job in batch["jobs"]:
                _numeric_object(job["ate"], ("rmse", "matched", "total"), path)
                _require(isinstance(job["ate"].get("axis_rmse"), list) and
                         len(job["ate"]["axis_rmse"]) == 3 and
                         all(type(x) in (int, float) and math.isfinite(x)
                             for x in job["ate"]["axis_rmse"]), "invalid-metric-value", path)
    c1_path = "md/loop/c001/evidence/C001_ATE_LOOK_1.json"
    cells = parsed[c1_path]["evaluation"]["cells"]
    _require(isinstance(cells, list) and len(cells) == 7, "unsupported-schema", c1_path)
    for cell in cells:
        _numeric_object(cell, ("n_per_arm", "ate_ceiling_m", "margin_m"), c1_path)
        for arm in ("candidate_by_repeat_m", "comparator_by_repeat_m"):
            _numeric_object(cell[arm], ("1", "2", "3", "4", "5"), c1_path)
        _numeric_object(cell["candidate_mean_bound"],
                        ("mean", "sample_sd", "standard_error", "upper_confidence_bound"), c1_path)
        _numeric_object(cell["contrast_candidate_minus_comparator"],
                        ("difference_candidate_minus_comparator", "lower_confidence_bound", "upper_confidence_bound"), c1_path)


def _validate_pack(pack):
    raw_pack = _bound_pack(pack)
    _require(isinstance(pack, dict) and pack.get("schema") == "srif.frozen-source-export.v1",
             "unsupported-pack-schema")
    repository, ref = pack.get("repository"), pack.get("source_ref")
    _require(isinstance(repository, str) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository),
             "invalid-repository")
    _require(isinstance(ref, str) and re.fullmatch(r"[0-9a-f]{40}", ref), "invalid-source-ref")
    sources = pack.get("files")
    _require(isinstance(sources, list) and len(sources) <= len(REQUIRED_PATHS), "invalid-source-count")
    files, parsed, supplied_ids = {}, {}, set()
    for file in sources:
        _require(isinstance(file, dict), "invalid-source-descriptor")
        path = file.get("path")
        _require(isinstance(path, str) and path in REQUIRED_PATHS, "unsupported-source-path")
        _require(path not in files, "duplicate-source-path", path)
        if "id" in file:
            supplied_id = file["id"]
            _require(isinstance(supplied_id, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", supplied_id),
                     "invalid-artifact-id", path)
            _require(supplied_id not in supplied_ids, "duplicate-artifact-id", path)
            supplied_ids.add(supplied_id)
        _require(file.get("source_ref") == ref, "source-ref-mismatch", path)
        _require(file.get("source_url") == "https://github.com/" + repository + "/blob/" + ref + "/" + path,
                 "source-url-mismatch", path)
        size = file.get("byte_count")
        _require(type(size) is int and 0 <= size <= MAX_CONTENT_BYTES, "invalid-source-size", path)
        for key, length in (("sha256", 64), ("git_blob_sha", 40)):
            _require(isinstance(file.get(key), str) and re.fullmatch(r"[0-9a-f]{" + str(length) + r"}", file[key]),
                     "invalid-source-digest", path)
        content = file.get("content")
        _require(isinstance(content, str), "missing-source-content", path)
        raw = content.encode("utf-8")
        _require(len(raw) == size, "source-length-mismatch", path)
        _require(digest(raw) == file["sha256"], "source-sha256-mismatch", path)
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
        _require(blob == file["git_blob_sha"], "source-git-blob-mismatch", path)
        files[path] = file
        if path.endswith(".json"):
            parsed[path] = _json(content, path)
        elif path.endswith(".jsonl"):
            for row in content.splitlines():
                if row.strip():
                    record = _json(row, path)
                    # The actual CANDIDATES ledger has one unversioned REVIEW
                    # context row; result-bearing rows remain schema version 1.
                    versioned = isinstance(record, dict) and type(record.get("schema_version")) is int and record["schema_version"] == 1
                    observed_review = (isinstance(record, dict) and path == "md/loop/CANDIDATES.jsonl" and
                                       record.get("record_type") == "REVIEW" and "schema_version" not in record)
                    _require(isinstance(record, dict) and isinstance(record.get("record_type"), str) and
                             (versioned or observed_review),
                             "missing-required-schema", path)
    _require(set(files) == set(REQUIRED_PATHS), "missing-required-source")
    _validate_shapes(parsed, files)
    return files, parsed, raw_pack


def project_pack(pack: dict) -> dict:
    """Verify supplied original bytes and return a bounded historical projection.

    Raises ProjectionRejected with stable .code and optional .path on invalid
    input. Returns no partial positive projection and mutates no input objects.
    """
    try:
        return _project_pack(pack)
    except ProjectionRejected:
        raise
    except (KeyError, IndexError, TypeError, ValueError, OverflowError, RecursionError) as error:
        raise ProjectionRejected("unsupported-source-schema") from error


REQUIRED_PATHS = ('audit/2026-11-19/model-profile-ab/manifest.json', 'audit/fixed-camera-euroc/reference-report.json', 'docs/super-board/runs/issue-147-qa-v9/REPORT.md', 'formal/rc/baseline/manifest.json', 'formal/rc/baseline/verification.log', 'md/loop/BASELINE.json', 'md/loop/CANDIDATES.jsonl', 'md/loop/FINDINGS.jsonl', 'md/loop/S001_CHECKER_EVIDENCE.json', 'md/loop/S001_CHECKER_VERDICT.json', 'md/loop/SHADOW_CANDIDATES.jsonl', 'md/loop/SHADOW_FINDINGS.jsonl', 'md/loop/c000/C000_COMPILED_EVIDENCE.json', 'md/loop/c000/C000_CURRENT_HEADS.json', 'md/loop/c000/C000_INPUT_CERTIFICATE.json', 'md/loop/c000/C000_NEGATIVE_COMPILED_EVIDENCE.json', 'md/loop/c000/C000_NEGATIVE_VERDICT.json', 'md/loop/c000/C000_POSITIVE_VERDICT.json', 'md/loop/c000/C000_REPLAY_REPORT.md', 'md/loop/c001/evidence/C001_ATE_LOOK_1.json', 'md/loop/c001/evidence/C001_CHECKER_VERDICT.json', 'md/loop/c001/evidence/C001_CLOSURE_CHECKER_FINAL.json', 'md/loop/c001/evidence/C001_CLOSURE_CHECKER_RESULT_REQUIRED.json', 'md/loop/c001/evidence/C001_LADDER_ABC_COMMANDS_20260806.md', 'md/loop/c001/evidence/build_runtime_premises.json', 'md/loop/c001/evidence/floating_point_environment_audit.json', 'md/loop/c001/evidence/ieee754_exponent_partition_proof.json', 'md/loop/c001/evidence/implementation_domain_cross_oracle.json', 'md/loop/c001/evidence/ladder_abc_exactness.json', 'md/loop/c001/evidence/raw_evidence_inventory.json', 'md/loop/c001/evidence/release_gate_certificate.json', 'md/loop/c001/evidence/site_failure_preservation.json', 'md/loop/c001/evidence/source_diff_inventory.json')

REQUIRED_JSON_KEYS = {'formal/rc/baseline/manifest.json': ('rc', 'proof', 'proof_pr3_head_at_planning', 'srif', 'sqrtVINS', 'lean', 'lake', 'mathlib', 'mathlib_packages', 'profile', 'native', 'qualified_history_axioms'), 'audit/fixed-camera-euroc/reference-report.json': ('decision', 'findings', 'limits', 'factory', 'factory_sha256', 'reference_manifest_sha256', 'rules', 'replays'), 'audit/2026-11-19/model-profile-ab/manifest.json': ('id', 'rc_base', 'historical_rc_base', 'build', 'profile', 'first_command', 'repeat_command', 'source_sha256', 'sequences', 'archived_repeat_command'), 'md/loop/BASELINE.json': ('schema_version', 'status', 'autonomy_enabled', 'sources', 'reference_campaign', 'build_profiles', 'primary_status', 'frozen_policy', 'provenance_template', 'holdout_reserve', 'planning_budgets'), 'md/loop/c000/C000_CURRENT_HEADS.json': ('sqrtVINS', 'srif', 'srif_vio'), 'md/loop/S001_CHECKER_EVIDENCE.json': ('candidate_id', 'checker_sha256', 'batches', 'checks'), 'md/loop/S001_CHECKER_VERDICT.json': ('candidate_id', 'checker_sha256', 'checks', 'errors', 'passed', 'schema_version'), 'md/loop/c000/C000_COMPILED_EVIDENCE.json': ('ate_look_evidence', 'authorization_scope', 'baseline', 'batches', 'candidate_id', 'compiler_sha256', 'evaluations', 'evaluator_tools', 'schema_version', 'summary'), 'md/loop/c000/C000_INPUT_CERTIFICATE.json': ('adapter_transform', 'authorization_scope', 'authorizing', 'candidate_id', 'corpus_rationale', 'manifests', 'pilot_kind', 'raw_corpus', 'schema_version', 'source_identity'), 'md/loop/c000/C000_NEGATIVE_COMPILED_EVIDENCE.json': ('ate_look_evidence', 'authorization_scope', 'baseline', 'batches', 'candidate_id', 'compiler_sha256', 'evaluations', 'evaluator_tools', 'schema_version', 'summary'), 'md/loop/c000/C000_NEGATIVE_VERDICT.json': ('authorizing', 'candidate_id', 'checker_sha256', 'checks', 'errors', 'evidence_mode', 'lifecycle_checked', 'passed', 'schema_version'), 'md/loop/c000/C000_POSITIVE_VERDICT.json': ('authorizing', 'candidate_id', 'checker_sha256', 'checks', 'errors', 'evidence_mode', 'lifecycle_checked', 'passed', 'schema_version'), 'md/loop/c001/evidence/C001_ATE_LOOK_1.json': ('authorization_scope', 'baseline', 'batch_manifests', 'candidate_id', 'candidate_preregistration_sha256', 'compiler_sha256', 'evaluation', 'evaluation_sha256', 'evaluator_id', 'evaluator_policy_sha256', 'evaluator_tools', 'jobs_sha256', 'kind', 'schema_version'), 'md/loop/c001/evidence/C001_CHECKER_VERDICT.json': ('authorizing', 'c001_closure', 'candidate_id', 'checker_sha256', 'checks', 'errors', 'evidence_mode', 'lifecycle_checked', 'passed', 'schema_version'), 'md/loop/c001/evidence/C001_CLOSURE_CHECKER_FINAL.json': ('authorizing', 'c001_closure', 'candidate_id', 'checker_sha256', 'checks', 'errors', 'evidence_mode', 'lifecycle_checked', 'passed', 'schema_version'), 'md/loop/c001/evidence/C001_CLOSURE_CHECKER_RESULT_REQUIRED.json': ('authorizing', 'c001_closure', 'candidate_id', 'checker_sha256', 'checks', 'errors', 'evidence_mode', 'lifecycle_checked', 'passed', 'schema_version'), 'md/loop/c001/evidence/build_runtime_premises.json': ('schema_version', 'mode', 'candidate_id', 'role', 'producer', 'producer_repo', 'producer_source_sha', 'obligations', 'passed'), 'md/loop/c001/evidence/floating_point_environment_audit.json': ('schema_version', 'mode', 'candidate_id', 'role', 'producer', 'producer_repo', 'producer_source_sha', 'obligations', 'passed'), 'md/loop/c001/evidence/ieee754_exponent_partition_proof.json': ('schema_version', 'mode', 'candidate_id', 'role', 'producer', 'producer_repo', 'producer_source_sha', 'obligations', 'passed'), 'md/loop/c001/evidence/implementation_domain_cross_oracle.json': ('schema_version', 'mode', 'candidate_id', 'role', 'producer', 'producer_repo', 'producer_source_sha', 'obligations', 'passed'), 'md/loop/c001/evidence/ladder_abc_exactness.json': ('schema_version', 'mode', 'candidate_id', 'role', 'producer', 'producer_repo', 'producer_source_sha', 'obligations', 'passed'), 'md/loop/c001/evidence/raw_evidence_inventory.json': ('candidate_id', 'profiles', 'schema_version', 'source_shas'), 'md/loop/c001/evidence/release_gate_certificate.json': ('schema_version', 'mode', 'candidate_id', 'role', 'producer', 'producer_repo', 'producer_source_sha', 'obligations', 'passed'), 'md/loop/c001/evidence/site_failure_preservation.json': ('schema_version', 'mode', 'candidate_id', 'role', 'producer', 'producer_repo', 'producer_source_sha', 'obligations', 'passed'), 'md/loop/c001/evidence/source_diff_inventory.json': ('aggregate_method', 'aggregate_sha256', 'candidate_id', 'repositories', 'schema_version')}

REQUIRED_SCHEMA_VERSIONS = {'md/loop/BASELINE.json': 2, 'md/loop/S001_CHECKER_VERDICT.json': 1, 'md/loop/c000/C000_COMPILED_EVIDENCE.json': 2, 'md/loop/c000/C000_INPUT_CERTIFICATE.json': 1, 'md/loop/c000/C000_NEGATIVE_COMPILED_EVIDENCE.json': 2, 'md/loop/c000/C000_NEGATIVE_VERDICT.json': 1, 'md/loop/c000/C000_POSITIVE_VERDICT.json': 1, 'md/loop/c001/evidence/C001_ATE_LOOK_1.json': 1, 'md/loop/c001/evidence/C001_CHECKER_VERDICT.json': 1, 'md/loop/c001/evidence/C001_CLOSURE_CHECKER_FINAL.json': 1, 'md/loop/c001/evidence/C001_CLOSURE_CHECKER_RESULT_REQUIRED.json': 1, 'md/loop/c001/evidence/build_runtime_premises.json': 1, 'md/loop/c001/evidence/floating_point_environment_audit.json': 1, 'md/loop/c001/evidence/ieee754_exponent_partition_proof.json': 1, 'md/loop/c001/evidence/implementation_domain_cross_oracle.json': 1, 'md/loop/c001/evidence/ladder_abc_exactness.json': 1, 'md/loop/c001/evidence/raw_evidence_inventory.json': 1, 'md/loop/c001/evidence/release_gate_certificate.json': 1, 'md/loop/c001/evidence/site_failure_preservation.json': 1, 'md/loop/c001/evidence/source_diff_inventory.json': 1}


def _project_pack(pack):
    files, parsed, raw_pack = _validate_pack(pack)
    ids = {path: files[path].get("id", f"A{i:02d}") for i, path in enumerate(sorted(files))}
    _require(len(set(ids.values())) == len(ids), "duplicate-artifact-id")
    claims = []

    def resolve(path, pointer):
        value = parsed[path]
        if pointer:
            _require(pointer.startswith('/'), 'unsupported-source-schema')
            for part in pointer[1:].split('/'):
                key = part.replace('~1', '/').replace('~0', '~')
                value = value[int(key)] if isinstance(value, list) else value[key]
        return value

    def jclaim(path, pointer):
        claim = {'artifact': ids[path], 'json_pointer': pointer, 'value': resolve(path, pointer)}
        claims.append(claim)
        return claim

    def fields(path, pointer, keys):
        value = resolve(path, pointer)
        claim = {'artifact': ids[path], 'json_pointer': pointer, 'values': {key: value[key] for key in keys if key in value}}
        claims.append(claim)
        return claim

    def projected_claim(path, pointer, values):
        claim = {'artifact': ids[path], 'json_pointer': pointer, 'values': values}
        claims.append(claim)
        return claim

    def lines(path, first, last=None):
        source = files[path]['content'].splitlines()
        last = last or first
        _require(1 <= first <= last <= len(source), 'unsupported-source-schema')
        claim = {'artifact': ids[path], 'lines': [first, last], 'source_text': '\n'.join(source[first - 1:last])}
        claims.append(claim)
        return claim

    def find_line(path, prefix):
        matches = [i for i, line in enumerate(files[path]['content'].splitlines(), 1) if line.startswith(prefix)]
        _require(len(matches) == 1, 'unsupported-source-schema')
        return matches[0]
    baseline_log = 'formal/rc/baseline/verification.log'
    baseline_manifest = 'formal/rc/baseline/manifest.json'
    baseline = {'lanes': ['historical-mathematical-proof-record', 'finite-numerical-checks'], 'proof_and_profile': fields(baseline_manifest, '', ['rc', 'proof', 'srif', 'sqrtVINS', 'lean', 'lake', 'mathlib', 'profile', 'qualified_history_axioms']), 'execution_finished_at': {**lines(baseline_log, 2), 'parsed_value': files[baseline_log]['content'].splitlines()[1].removeprefix('Run completed: '), 'parse_rule': "literal suffix after 'Run completed: '"}, 'execution_started_at': None, 'reported_exit': {**lines(baseline_log, 4), 'parsed_value': int(files[baseline_log]['content'].splitlines()[3].removeprefix('Exit: ')), 'parse_rule': "decimal integer after 'Exit: '"}, 'revision_bindings': lines(baseline_log, 6, 12), 'formal_axiom_audit': lines(baseline_log, 273), 'native_reported_outcomes': [lines(baseline_log, i) for i in (329, 358, 384, 385)], 'expected_rejections': [lines(baseline_log, 387, 388), lines(baseline_log, 390, 394), lines(baseline_log, 396, 397)], 'fresh_kernel_check': False, 'trajectory_quality_assessed': False}
    _require(re.fullmatch('Run completed: [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', files[baseline_log]['content'].splitlines()[1]), 'unsupported-source-schema')
    _require(re.fullmatch('Exit: [0-9]+', files[baseline_log]['content'].splitlines()[3]), 'unsupported-source-schema')
    prpath = 'docs/super-board/runs/issue-147-qa-v9/REPORT.md'
    pr149 = {'lanes': ['finite-numerical-checks', 'finite-implementation-correspondence'], 'revision_bindings': lines(prpath, 10, 12), 'numeric_counts': {'contract_ctests_passed': 5, 'native_ctest_invocations_passed': 3, 'ordered_events_per_clean_O1_capture': 21, 'rejected_input_edits': 15, 'rejected_raw_state_cut_edits': 3}, 'numeric_count_sources': {'contract_ctests_passed': lines(prpath, 14), 'native_ctest_invocations_passed': lines(prpath, 14), 'ordered_events_per_clean_O1_capture': lines(prpath, 15), 'rejected_input_edits': lines(prpath, 27), 'rejected_raw_state_cut_edits': lines(prpath, 27)}, 'numeric_count_parse_rule': 'explicit English count words or decimal digits in cited source sentence; no inferred invocations', 'repeat_and_optimization_results': lines(prpath, 14, 19), 'negative_controls': lines(prpath, 21, 32), 'scope': lines(prpath, 41, 44), 'archive_digest': lines(prpath, 64), 'execution_started_at': None, 'execution_finished_at': None, 'archive_bytes_verified_on_minis_by_this_transfer': False, 'fresh_kernel_check': False, 'trajectory_quality_assessed': False}
    fixedpath = 'audit/fixed-camera-euroc/reference-report.json'
    fixed = {'lane': 'trajectory-quality', 'source_decision': jclaim(fixedpath, '/decision'), 'rules': fields(fixedpath, '', ['limits', 'rules', 'factory', 'factory_sha256', 'reference_manifest_sha256']), 'execution_started_at': None, 'execution_finished_at': None, 'replays': []}
    fixed_arm_count = 0
    for i, replay in enumerate(parsed[fixedpath]['replays']):
        rp = f'/replays/{i}'
        out = {'replay_index': i, 'binding': fields(fixedpath, rp, ['base_sha', 'head_sha']), 'environment': fields(fixedpath, rp + '/environment', ['profile', 'config_sha256', 'profile_env_sha256', 'srif', 'sqrtVINS', 'scorer_module_sha256', 'metric_policy']), 'sequence_pairs': []}
        for seq, pair in replay['sequences'].items():
            sp = rp + '/sequences/' + escape(seq)
            projected = {'sequence': seq, 'sequence_locator': {'artifact': ids[fixedpath], 'json_pointer': sp}, 'data': fields(fixedpath, sp + '/data', ['common_ticks', 'gt_covered_ticks', 'rpe_pairs']), 'arms': []}
            for arm in ('base', 'head'):
                projected['arms'].append({'arm': arm, 'observations': fields(fixedpath, sp + '/' + arm, ['metrics', 'initialization_latency_s', 'missing_ticks'])})
                fixed_arm_count += 1
            out['sequence_pairs'].append(projected)
        fixed['replays'].append(out)
    _require(fixed_arm_count == 36, 'unsupported-source-schema')
    abpath = 'audit/2026-11-19/model-profile-ab/manifest.json'
    model_ab = {'lane': 'trajectory-quality', 'binding': fields(abpath, '', ['id', 'rc_base', 'historical_rc_base', 'build', 'profile']), 'execution_started_at': None, 'execution_finished_at': None, 'metrics_scope': 'one published metrics object per sequence; no separate base/head metric arrays in source', 'results': [jclaim(abpath, f'/sequences/{i}') for i in range(len(parsed[abpath]['sequences']))]}
    _require(len(model_ab['results']) == 6, 'unsupported-source-schema')
    c0path = 'md/loop/c000/C000_COMPILED_EVIDENCE.json'
    c0cert = 'md/loop/c000/C000_INPUT_CERTIFICATE.json'
    c000 = {'lanes': ['finite-numerical-checks', 'trajectory-quality', 'historical-replay-integrity'], 'binding': jclaim(c0cert, '/source_identity'), 'corpus_summary': fields(c0cert, '/raw_corpus', ['artifact_count', 'job_count', 'total_bytes', 'inventory_canonical_sha256']), 'reported_compiler_summary': fields(c0path, '', ['candidate_id', 'authorization_scope', 'schema_version', 'compiler_sha256', 'summary']), 'execution_started_at': None, 'execution_finished_at': None, 'batches': [], 'current_heads_is_not_measured_source_tuple': True, 'original_raw_corpus_reverified_by_this_transfer': False}
    c000_job_count = 0
    for bi, batch in enumerate(parsed[c0path]['batches']):
        bp = f'/batches/{bi}'
        out = {'binding': fields(c0path, bp, ['batch_id', 'artifact_schema_version', 'finalization_policy', 'provenance']), 'jobs': []}
        for ji, job in enumerate(batch['jobs']):
            jp = bp + f'/jobs/{ji}'
            out['jobs'].append(projected_claim(c0path, jp, {**{k: job[k] for k in ('job_id', 'source_variant', 'success')}, 'meta': {k: job['meta'][k] for k in ('build', 'calib', 'config', 'estimator', 'rc', 'seq', 'stereo', 'vkey')}, 'manifest_env': {k: job['manifest_env'][k] for k in ('SRIF_BATCH_Q1_TOPOLOGY', 'FEJ_ON', 'SLAM_OFF', 'SIM_CALIB', 'SQV_PIXEL_MODE') if k in job['manifest_env']}, 'ate': job['ate']}))
            c000_job_count += 1
        c000['batches'].append(out)
    _require(c000_job_count == 188, 'unsupported-source-schema')
    c000['reported_verdicts'] = [fields('md/loop/c000/' + name, '', ['authorizing', 'candidate_id', 'checker_sha256', 'errors', 'evidence_mode', 'lifecycle_checked', 'passed', 'schema_version']) for name in ('C000_POSITIVE_VERDICT.json', 'C000_NEGATIVE_VERDICT.json')]
    c0report = 'md/loop/c000/C000_REPLAY_REPORT.md'
    c000['report_result_tables'] = []
    reportlines = files[c0report]['content'].splitlines()
    for i, line in enumerate(reportlines, 1):
        if line.startswith('| ') and (not line.startswith('| Gate')) and (not line.startswith('| Sequence')):
            c000['report_result_tables'].append(lines(c0report, i))
    c000['negative_control_interpretation'] = 'expected corrupted-copy rejection; historical positive receipt is non-authorizing'
    c1root = 'md/loop/c001/evidence/'
    c1ate = c1root + 'C001_ATE_LOOK_1.json'
    c1raw = c1root + 'raw_evidence_inventory.json'
    c001 = {'lanes': ['historical-formal-obligation-record', 'finite-numerical-checks', 'finite-implementation-correspondence', 'trajectory-quality'], 'source_binding': jclaim(c1raw, '/source_shas'), 'raw_log_digest_refs': jclaim(c1raw, '/profiles'), 'evaluation_binding': fields(c1ate, '', ['authorization_scope', 'baseline', 'batch_manifests', 'candidate_id', 'candidate_preregistration_sha256', 'compiler_sha256', 'evaluation_sha256', 'evaluator_id', 'evaluator_policy_sha256', 'evaluator_tools', 'jobs_sha256', 'kind', 'schema_version']), 'evaluation_summary': fields(c1ate, '/evaluation', [k for k in parsed[c1ate]['evaluation'] if k != 'cells']), 'execution_started_at': None, 'execution_finished_at': None, 'cells': [], 'reported_certificates': [], 'fresh_kernel_check': False, 'current_candidate_authorization': 'not-assessed'}
    for i, cell in enumerate(parsed[c1ate]['evaluation']['cells']):
        pointer = f'/evaluation/cells/{i}'
        precision = cell['cell'].split(':')[2]
        _require(precision in ('double', 'native_fp32'), 'unsupported-source-schema')
        c001['cells'].append({'precision_label': precision, 'precision_derivation': {'artifact': ids[c1ate], 'json_pointer': pointer + '/cell', 'rule': 'third colon-delimited literal token'}, 'reported_evaluation': jclaim(c1ate, pointer)})
    _require(len(c001['cells']) == 7, 'unsupported-source-schema')
    for name in ('build_runtime_premises.json', 'floating_point_environment_audit.json', 'ieee754_exponent_partition_proof.json', 'implementation_domain_cross_oracle.json', 'ladder_abc_exactness.json', 'release_gate_certificate.json', 'site_failure_preservation.json'):
        path = c1root + name
        c001['reported_certificates'].append({'summary': fields(path, '', ['schema_version', 'mode', 'candidate_id', 'role', 'producer', 'producer_repo', 'producer_source_sha', 'passed']), 'obligation_reported_flags': {key: fields(path, '/obligations/' + escape(key), ['passed']) for key in parsed[path]['obligations']}, 'original_obligation_bytes_reverified_by_this_transfer': False})
    c001['reported_checker_stages'] = [fields(c1root + name, '', ['authorizing', 'candidate_id', 'checker_sha256', 'errors', 'evidence_mode', 'lifecycle_checked', 'passed', 'schema_version', 'c001_closure']) for name in ('C001_CHECKER_VERDICT.json', 'C001_CLOSURE_CHECKER_RESULT_REQUIRED.json', 'C001_CLOSURE_CHECKER_FINAL.json')]
    loop = {'lane': 'process-context-and-reported-results', 'canonical_board': False, 'task_state_writer': False, 'execution_started_at': None, 'execution_finished_at': None, 'ledgers': []}
    context_types = {'CONTROL', 'PREREGISTER', 'BUDGET_STATE', 'TRANSITION', 'SOURCE_FREEZE', 'MEASUREMENT_FREEZE', 'REVIEW', 'FINDING', 'FINDING_STATE', 'CONTROL_TRANSITION', 'PREREGISTER_CLARIFICATION', 'SOURCE_FREEZE_SUPERSEDED_PRE_METRIC', 'SOURCE_REVIEW_RESULT', 'LATENCY_RETRY_HARNESS_SUPERSEDES', 'LATENCY_RETRY_READY', 'LATENCY_RETRY_READY_FINAL', 'TERMINAL'}
    result_types = {'C000_POSITIVE_RESULT', 'C000_NEGATIVE_CONTROL', 'LADDER_ABC_RESULT', 'ATE_LOOK_DECISION', 'C001_CLOSURE_RESULT', 'REMOTE_TEST_RESULT', 'REMOTE_TEST_RESULT_AFTER_SUPERSESSION', 'SIMULATION_BATCH_RESULT', 'ZERO_PATH_BATCH_RESULT', 'LATENCY_BATCH_RESULT', 'SHADOW_CHECKER_REHEARSAL', 'LATENCY_BATCH_INFRA_ATTEMPT'}
    ledger_rows = {}
    for name in ('CANDIDATES.jsonl', 'FINDINGS.jsonl', 'SHADOW_CANDIDATES.jsonl', 'SHADOW_FINDINGS.jsonl'):
        path = 'md/loop/' + name
        records = [(i, json.loads(line)) for i, line in enumerate(files[path]['content'].splitlines(), 1) if line.strip()]
        ledger_rows[path] = records
        item = {'artifact': ids[path], 'record_count': len(records), 'type_counts': dict(collections.Counter((r['record_type'] for _, r in records))), 'count_derivation': 'all nonblank source JSONL lines, no truncation', 'record_types': {}}
        for line, r in records:
            typ = r['record_type']
            classification = 'context-not-execution' if typ in context_types else 'reported-result' if typ in result_types else 'mixed-or-unprojected-payload'
            item['record_types'].setdefault(typ, {'classification': classification, 'source_lines': []})['source_lines'].append(line)
        loop['ledgers'].append(item)
    loopbaseline = 'md/loop/BASELINE.json'
    loop['frozen_reference_status'] = fields(loopbaseline, '', ['schema_version', 'status', 'autonomy_enabled', 'sources', 'reference_campaign', 'build_profiles', 'primary_status'])
    shadowpath = 'md/loop/SHADOW_CANDIDATES.jsonl'
    terminal = [(line, r) for line, r in ledger_rows[shadowpath] if r['record_type'] == 'TERMINAL']
    _require(len(terminal) == 1, 'unsupported-source-schema')
    terminal_line, terminal_data = terminal[0]
    s001 = {'lane': 'rehearsal', 'execution_started_at': None, 'execution_finished_at': None, 'terminal_source': {'artifact': ids[shadowpath], 'line': terminal_line}, 'terminal_values': {k: terminal_data[k] for k in ('record_type', 'candidate_id', 'status', 'metric_jobs_consumed', 'required_checks_passed', 'protected_cells_exact', 'timing_claim', 'performance_claim', 'merge_allowed', 'measurements_reusable', 'rationale')}, 'reported_checker': jclaim('md/loop/S001_CHECKER_VERDICT.json', ''), 'reported_evidence': fields('md/loop/S001_CHECKER_EVIDENCE.json', '', ['candidate_id', 'checker_sha256', 'checks'])}
    artifacts = []
    for path in sorted(files):
        file = files[path]
        artifacts.append({'id': ids[path], **{key: file[key] for key in ('path', 'source_url', 'source_ref', 'byte_count', 'sha256', 'git_blob_sha')}})
    projection = {'schema': 'srif.frozen-evidence-projection.v1', 'repository': pack['repository'], 'source_ref': pack['source_ref'], 'source_pack': {'canonical_encoding': 'UTF-8 sorted compact JSON plus LF', 'canonical_byte_count': len(raw_pack), 'canonical_sha256': digest(raw_pack), 'source_artifact_count': len(files)}, 'provenance': {'original_byte_verification': 'all supplied UTF-8 original contents match supplied length, SHA-256 and Git blob SHA descriptors', 'descriptor_origin_and_git_tree_membership': 'caller responsibility; not established by this pure function', 'receiver_persistence': 'not-assessed', 'output_embeds_originals': False, 'source_verdict_semantics': 'reported-historical-result; not a new scientific execution or current PASS', 'fresh_scientific_execution': False, 'current_candidate_applicability': 'not-assessed', 'default_execution_started_at': None, 'default_execution_finished_at': None, 'time_policy': 'source explicit execution time only; ingestion/commit/file/batch-name time is not execution time'}, 'locator_contract': {'json_pointer': 'RFC6901; value is exact selected subtree; values projects original named child keys without renaming', 'nested_leaf': 'append escaped object keys or decimal array indices to the record json_pointer to locate every nested claim; values may prune object keys at any nesting level but never rename them or omit elements of a selected array', 'lines': 'inclusive 1-based physical lines in exact UTF-8 source file', 'source_text': 'exact selected lines joined with LF; no raw-file identity is claimed for the projection', 'derived_values': 'count/precision/parsed fields state their derivation separately'}, 'board_boundary': {'basis': 'operator task boundary', 'task_state_owner': 'existing Super Board on Blade', 'task_state_write_allowed': False, 'live_canonical_board_evidence': False}, 'artifacts': artifacts, 'families': {'baseline': baseline, 'pr149': pr149, 'fixed_camera': fixed, 'model_profile_ab': model_ab, 'c000': c000, 'c001': c001, 's001': s001, 'loop': loop}, 'coverage': {'artifact_identities': 33, 'fixed_camera_arm_records': fixed_arm_count, 'model_profile_ab_sequence_records': len(model_ab['results']), 'c000_job_ate_records': c000_job_count, 'c001_ate_cells': len(c001['cells']), 'originals_verified_in_input': len(files), 'receiver_persistence': 'not-assessed', 'output_embeds_originals': False, 'missing_raw_artifacts': [{'family': 'C000', 'kind': 'referenced historical raw corpus', 'artifacts': 1380, 'bytes': 328810643, 'status': 'not-in-source-pack-or-projection'}, {'family': 'PR149', 'kind': 'native archive bytes', 'status': 'report-and-recorded-digest-only'}, {'family': 'C001', 'path': 'md/loop/c001/evidence/compiled_release_evidence.json', 'bytes': 2024813, 'status': 'discovered-not-fetched'}, {'family': 'C001', 'path': 'md/loop/c001/evidence/raw/', 'status': 'not-traversed'}, {'family': 'C001', 'path': 'md/loop/c001/evidence/obligations/', 'status': 'not-traversed'}], 'projection_omissions': ['repetitive per-job raw artifact hash maps in C000 remain linked by exact compiled source identity', 'fixed-camera raw binary/data/trajectory hash maps, explicit range/gap arrays remain linked by exact report identity; all 36 arm metrics, initialization latency, missing-tick counts and paired sample counts retained', 'model A/B source-file hash inventory remains linked by exact manifest identity', 'full loop payloads not projected beyond type counts, physical line index and selected scientific families', 'native baseline log sections beyond explicitly cited summary and controls', 'commands and source-diff inventory content retained by source identity only', 'S001 raw job ID inventory remains linked by exact checker-evidence identity'], 'excluded_proposal': 'md/loop/c001/evidence/C001_CLOSURE_RESULT_PROPOSAL.json', 'unsupported_schema_policy': 'reject unsupported required structure; keep explicitly unprojected payloads source-linked; no inferred PASS or task state'}}

    def is_projection(value, selected):
        if isinstance(selected, dict):
            return isinstance(value, dict) and all((k in value and is_projection(value[k], v) for k, v in selected.items()))
        return value == selected
    for claim in claims:
        path = next((p for p, a in ids.items() if a == claim['artifact']))
        if 'json_pointer' in claim:
            value = resolve(path, claim['json_pointer'])
            if 'value' in claim:
                _require(claim['value'] == value, 'unsupported-source-schema')
            else:
                _require(is_projection(value, claim['values']), 'unsupported-source-schema')
        elif 'lines' in claim:
            first, last = claim['lines']
            _require(claim['source_text'] == '\n'.join(files[path]['content'].splitlines()[first - 1:last]), 'unsupported-source-schema')
    _require(files[prpath]['content'].splitlines()[13] == 'Five contract CTests passed. All three native CTest invocations passed.', 'unsupported-source-schema')
    _require('21 ordered events' in files[prpath]['content'].splitlines()[14], 'unsupported-source-schema')
    _require(files[prpath]['content'].splitlines()[26].startswith('All 15 input edits and the three raw state-cut edits are rejected.'), 'unsupported-source-schema')
    return projection
