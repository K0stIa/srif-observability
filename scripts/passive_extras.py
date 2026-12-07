def verify_extras(checkout, gitmeta, destination, source_ref, source_tree=None):
    """gitmeta[path] = {mode: '100644'|'100755', type: 'blob', oid: hex40, size: int}."""
    import hashlib, json, os, pathlib, re, stat
    limit, expected_count = 4 * 1024 * 1024, 83
    if not re.fullmatch(r'[0-9a-f]{40}', source_ref): raise ValueError('invalid source ref')
    if source_tree is not None and not re.fullmatch(r'[0-9a-f]{40}', source_tree): raise ValueError('invalid source tree')
    root = os.open(checkout, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    inputs, descriptors, results = {}, {}, []
    sha = lambda b: hashlib.sha256(b).hexdigest()
    canonical = lambda b: json.dumps(json.loads(b), sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('utf-8')
    def checked_read(path):
        parts = pathlib.PurePosixPath(path).parts
        if not parts or pathlib.PurePosixPath(path).is_absolute() or any(p in ('.', '..') for p in parts) or '/'.join(parts) != path or '\\' in path or '\x00' in path: raise ValueError('unsafe relative path')
        m = gitmeta[path]
        if m.get('type') != 'blob' or m.get('mode') not in ('100644', '100755') or not re.fullmatch(r'[0-9a-f]{40}', m.get('oid', '')): raise ValueError('invalid Git metadata')
        if type(m.get('size')) is not int or not 0 <= m['size'] <= limit: raise ValueError('metadata size exceeds bound')
        d = os.dup(root)
        try:
            for part in parts[:-1]:
                n = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=d)
                os.close(d); d = n
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
        finally: os.close(d)
        with os.fdopen(fd, 'rb') as f:
            before = os.fstat(f.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size != m['size']: raise ValueError('not regular or unexpected size')
            data = f.read(limit + 1); after = os.fstat(f.fileno())
        stable = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if stable(before) != stable(after) or len(data) != m['size']: raise ValueError('file changed during read')
        blob = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\x00' + data).hexdigest()
        if blob != m['oid']: raise ValueError('Git blob mismatch')
        return data, {'path': path, 'byte_count': len(data), 'git_blob_sha': blob, 'raw_sha256': sha(data)}
    def source(path, jsonl=False):
        data, identity = checked_read(path); inputs[path] = identity
        return [json.loads(line) for line in data.splitlines() if line.strip()] if jsonl else json.loads(data)
    def add(path, family, raw=None, canon=None, declared=None):
        if path in descriptors: raise ValueError('duplicate descriptor: ' + path)
        for digest in (raw, canon, declared):
            if digest is not None and not re.fullmatch(r'[0-9a-f]{64}', digest): raise ValueError('invalid expected digest')
        descriptors[path] = {'family': family, 'raw_expected': raw, 'canonical_expected': canon, 'manifest_sha256_declared': declared}
    try:
        prefix = 'md/loop/c001/evidence/'
        inventory = source(prefix + 'raw_evidence_inventory.json')
        for profile, names in inventory['profiles'].items():
            for name, digest in names.items(): add(prefix + 'raw/' + profile + '/' + name, 'c001_raw_log', raw=digest)
        roles = ('build_runtime_premises', 'floating_point_environment_audit', 'ieee754_exponent_partition_proof', 'implementation_domain_cross_oracle', 'ladder_abc_exactness', 'release_gate_certificate', 'site_failure_preservation')
        for role in roles:
            for item in source(prefix + role + '.json')['obligations'].values(): add(item['evidence_relpath'], 'c001_obligation', raw=item['evidence_sha256'])
        for item in source('md/loop/c000/C000_INPUT_CERTIFICATE.json')['manifests']:
            add('md/loop/c000/original_manifests/' + item['filename'], 'c000_original_manifest', raw=item['original_sha256'])
            add('md/loop/c000/replay_manifests/' + item['filename'], 'c000_replay_manifest', raw=item['adapter_sha256'], canon=item['adapter_canonical_sha256'])
        ledger = source('md/loop/CANDIDATES.jsonl', jsonl=True)
        def record(kind):
            found = [r for r in ledger if r.get('candidate_id') == 'C001' and r.get('record_type') == kind]
            if len(found) != 1: raise ValueError('ambiguous or absent ledger record: ' + kind)
            return found[0]
        for item in record('MEASUREMENT_FREEZE')['manifests']: add(item['manifest_relpath'], 'c001_measurement_manifest', declared=item['manifest_sha256'])
        compiled = [a for a in record('C001_CLOSURE_INPUT')['artifacts'] if a['role'] == 'compiled_release_evidence']
        if len(compiled) != 1: raise ValueError('ambiguous compiled-release source')
        add(compiled[0]['relpath'], 'c001_compiled_release', raw=compiled[0]['sha256'], canon=record('C001_CLOSURE_RESULT')['compiled_evidence_sha256'])
        counts = {f: sum(d['family'] == f for d in descriptors.values()) for f in {d['family'] for d in descriptors.values()}}
        if len(descriptors) != expected_count or counts != {'c001_raw_log': 14, 'c001_obligation': 49, 'c000_original_manifest': 8, 'c000_replay_manifest': 8, 'c001_measurement_manifest': 3, 'c001_compiled_release': 1}: raise ValueError('unexpected source cardinalities')
        if os.path.commonpath((os.path.realpath(checkout), os.path.realpath(destination))) == os.path.realpath(checkout): raise ValueError('destination must be outside checkout')
        os.mkdir(destination, 0o700); os.mkdir(os.path.join(destination, 'blobs'), 0o700)
        def private_write(relative, data, mode):
            path = os.path.join(destination, relative)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(data); f.flush(); os.fsync(f.fileno()); os.fchmod(f.fileno(), mode)
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as f:
                if f.read(len(data) + 1) != data: raise ValueError('persisted bytes mismatch')
        stored = set()
        for path, declared in sorted(descriptors.items()):
            row = {'path': path, **declared, 'git_verified': False, 'verified': False}
            try:
                data, identity = checked_read(path); row.update(identity); row['git_verified'] = True
                digest = row['raw_sha256']; blob_path = 'blobs/' + digest
                if digest not in stored: private_write(blob_path, data, 0o400); stored.add(digest)
                row['persisted_blob'] = blob_path
                canon = sha(canonical(data)) if declared['canonical_expected'] or declared['manifest_sha256_declared'] else None
                row['canonical_sha256'] = canon
                if declared['raw_expected'] and digest != declared['raw_expected']: raise ValueError('raw source-link SHA256 mismatch')
                if declared['canonical_expected'] and canon != declared['canonical_expected']: raise ValueError('canonical source-link SHA256 mismatch')
                if declared['manifest_sha256_declared']:
                    matches = [encoding for encoding, value in (('raw', digest), ('canonical_json', canon)) if value == declared['manifest_sha256_declared']]
                    row['manifest_hash_observed_matching_encodings'] = matches
                    if not matches: raise ValueError('declared manifest digest matches neither recorded encoding')
                row['verified'] = True
            except (OSError, ValueError, KeyError, TypeError) as error: row['error'] = str(error)
            results.append(row)
        scope = 'Passive Git/source-link byte integrity only; no scientific rerun, proof verification, current authorization or task-state mutation.'
        receipt = {'schema': 'srif.passive-extra-readback.v1', 'source_ref': source_ref, 'source_tree': source_tree, 'hash_scope': scope, 'manifest_digest_policy': 'Unqualified manifest_sha256 fields retain their source name; observed matching encoding is recorded, not silently interpreted.', 'input_sources': list(inputs.values()), 'expected_count': expected_count, 'family_counts': counts, 'artifacts': results}
        encoded = (json.dumps(receipt, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode()
        private_write('receipt.json', encoded, 0o600)
        return {'expected_count': expected_count, 'git_verified_count': sum(r['git_verified'] for r in results), 'verified_count': sum(r['verified'] for r in results), 'failed_paths': [{'path': r['path'], 'reason': r.get('error', 'unknown')} for r in results if not r['verified']], 'hash_scope': scope, 'receipt_sha256': sha(encoded), 'persisted_unique_blobs': len(stored)}
    finally: os.close(root)
