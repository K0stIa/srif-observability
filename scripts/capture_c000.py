def capture_c000(runs_root, certificate_bytes, certificate_sha256, destination, archive_ref):
    """Copy only certificate-listed bytes into a NEW private destination; never run source code."""
    import hashlib, json, os, re, stat
    runs_root, destination = os.fspath(runs_root), os.fspath(destination)
    per_file, total_limit, chunk_size = 20 * 1024 * 1024, 400 * 1024 * 1024, 1024 * 1024
    sha = lambda b: hashlib.sha256(b).hexdigest()
    if type(certificate_bytes) is not bytes or len(certificate_bytes) > 4 * 1024 * 1024: raise ValueError('certificate input bound')
    if not re.fullmatch(r'[0-9a-f]{64}', certificate_sha256) or sha(certificate_bytes) != certificate_sha256: raise ValueError('certificate hash mismatch')
    if not re.fullmatch(r'[0-9a-f]{40}', archive_ref): raise ValueError('invalid archive source ref')
    cert = json.loads(certificate_bytes)
    if cert.get('schema_version') != 1 or cert.get('candidate_id') != 'C000' or cert.get('authorization_scope') != 'C000_REPLAY_ONLY' or cert.get('authorizing') is not False: raise ValueError('wrong certificate scope')
    tested_identity = cert['source_identity']
    if not isinstance(tested_identity, dict) or any(not re.fullmatch(r'[0-9a-f]{40}', tested_identity['source_commits'].get(repo, '')) for repo in ('srif_vio', 'srif', 'sqrtVINS')): raise ValueError('invalid tested source identity')
    corpus, descriptors, jobs, paths = cert['raw_corpus'], [], set(), set()
    inventory_bytes = json.dumps(corpus['batches'], sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()
    if sha(inventory_bytes) != corpus['inventory_canonical_sha256']: raise ValueError('inventory root mismatch')
    for bi, batch in enumerate(corpus['batches']):
        for ji, job in enumerate(batch['jobs']):
            jid, vkey = job['job_id'], job['vkey']
            if not re.fullmatch(r'[0-9a-f]{40}', jid) or jid in jobs or not re.fullmatch(r'[0-9a-f]{40}', vkey): raise ValueError('unsafe or duplicate job identity')
            jobs.add(jid)
            for ai, artifact in enumerate(job['artifacts']):
                name, size, digest = artifact['name'], artifact['size'], artifact['sha256']
                if not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', name) or name in ('.', '..'): raise ValueError('unsafe artifact component')
                if type(size) is not int or not 0 <= size <= per_file or not re.fullmatch(r'[0-9a-f]{64}', digest): raise ValueError('artifact size or digest invalid')
                path = jid + '/' + name
                if path in paths: raise ValueError('duplicate artifact path')
                paths.add(path); descriptors.append({'path': path, 'batch_id': batch['batch_id'], 'job_id': jid, 'vkey': vkey, 'expected_bytes': size, 'expected_sha256': digest, 'certificate_pointer': f'/raw_corpus/batches/{bi}/jobs/{ji}/artifacts/{ai}'})
    expected_bytes = sum(d['expected_bytes'] for d in descriptors)
    if not 0 < len(descriptors) <= 1380 or not 0 < len(jobs) <= 188 or len(descriptors) != corpus['artifact_count'] or len(jobs) != corpus['job_count'] or expected_bytes != corpus['total_bytes'] or expected_bytes > total_limit: raise ValueError('certificate counts or total bound')
    if not os.path.isabs(runs_root) or not os.path.isabs(destination) or os.path.commonpath((os.path.realpath(runs_root), os.path.realpath(destination))) == os.path.realpath(runs_root): raise ValueError('require absolute separate destination')
    root = os.open(runs_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    records, stored, bytes_read, readback_bytes = [], set(), 0, 0
    stable = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    try:
        os.mkdir(destination, 0o700); blobs = os.path.join(destination, 'blobs'); os.mkdir(blobs, 0o700)
        def readback(path, expected_size, expected_digest, expected_mode):
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
                before = os.fstat(f.fileno()); h = hashlib.sha256(); consumed = 0
                if not stat.S_ISREG(before.st_mode) or before.st_size != expected_size or stat.S_IMODE(before.st_mode) != expected_mode: raise ValueError('persisted file identity or mode mismatch')
                while consumed < expected_size:
                    block = f.read(min(chunk_size, expected_size - consumed))
                    if not block: break
                    consumed += len(block); h.update(block)
                after = os.fstat(f.fileno())
            if stable(before) != stable(after) or consumed != expected_size or h.hexdigest() != expected_digest: raise ValueError('persisted byte readback mismatch')
            return consumed
        for index, descriptor in enumerate(descriptors):
            row = dict(descriptor, verified=False, persisted_blob=None, observed_bytes=None, observed_sha256=None)
            temporary = os.path.join(destination, 'capture-part-' + str(index))
            try:
                directory = os.open(descriptor['job_id'], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
                try: fd = os.open(descriptor['path'].split('/')[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                finally: os.close(directory)
                with os.fdopen(fd, 'rb') as source:
                    before = os.fstat(source.fileno()); row['observed_stat_bytes'] = before.st_size
                    if not stat.S_ISREG(before.st_mode): raise ValueError('source is not a regular file')
                    if before.st_size > per_file: raise ValueError('source exceeds 20 MiB file bound')
                    if bytes_read + before.st_size > total_limit: raise ValueError('source exceeds remaining 400 MiB budget')
                    output_fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    h, consumed = hashlib.sha256(), 0
                    with os.fdopen(output_fd, 'wb') as output:
                        while consumed < before.st_size:
                            block = source.read(min(chunk_size, before.st_size - consumed))
                            if not block: break
                            consumed += len(block); bytes_read += len(block); h.update(block); output.write(block)
                        output.flush(); os.fsync(output.fileno()); os.fchmod(output.fileno(), 0o400)
                    after = os.fstat(source.fileno())
                row.update(observed_bytes=consumed, observed_sha256=h.hexdigest())
                if stable(before) != stable(after) or consumed != before.st_size: raise ValueError('source changed or short read')
                digest = h.hexdigest(); target = os.path.join(blobs, digest)
                if digest not in stored:
                    # Link only our newly written staging file, never any source inode.
                    os.link(temporary, target, follow_symlinks=False)
                    readback_bytes += readback(target, consumed, digest, 0o400); stored.add(digest)
                row['persisted_blob'] = 'blobs/' + digest
                row['verified'] = consumed == descriptor['expected_bytes'] and digest == descriptor['expected_sha256']
                row['status'] = 'verified_expected_bytes' if row['verified'] else 'observed_bytes_mismatch'
            except (OSError, ValueError) as error:
                row.update(status='missing' if isinstance(error, FileNotFoundError) else 'unverified_read', error_type=type(error).__name__, error=str(error))
            finally:
                if os.path.lexists(temporary): os.unlink(temporary)
            records.append(row)
        scope = 'Passive acquisition and byte integrity of historical C000 artifacts only; no mathematical proof, numerical rerun, new trajectory assessment or current authorization.'
        receipt = {'schema': 'srif.c000-original-acquisition.v1', 'archive_repository': 'K0stIa/srif_vio', 'archive_source_ref': archive_ref, 'certificate_source_path': 'md/loop/c000/C000_INPUT_CERTIFICATE.json', 'certificate_sha256': certificate_sha256, 'certificate_git_blob_sha_computed': hashlib.sha1(b'blob ' + str(len(certificate_bytes)).encode() + b'\x00' + certificate_bytes).hexdigest(), 'inventory_canonical_sha256': corpus['inventory_canonical_sha256'], 'tested_source_identity': tested_identity, 'authorization_scope': 'C000_REPLAY_ONLY', 'authorizing': False, 'source_root': runs_root, 'source_execution_timestamp': None, 'hash_scope': scope, 'expected_jobs': len(jobs), 'expected_artifacts': len(descriptors), 'expected_bytes': expected_bytes, 'source_bytes_read': bytes_read, 'unique_persisted_readback_bytes': readback_bytes, 'artifacts': records}
        encoded = (json.dumps(receipt, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n').encode()
        receipt_path = os.path.join(destination, 'receipt.json')
        receipt_fd = os.open(receipt_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(receipt_fd, 'wb') as output:
            output.write(encoded); output.flush(); os.fsync(output.fileno()); os.fchmod(output.fileno(), 0o600)
        readback(receipt_path, len(encoded), sha(encoded), 0o600)
        failed = [{'path': r['path'], 'status': r['status'], 'error': r.get('error')} for r in records if not r['verified']]
        return {'expected_jobs': len(jobs), 'expected_artifacts': len(descriptors), 'expected_bytes': expected_bytes, 'verified_artifacts': sum(r['verified'] for r in records), 'captured_artifacts': sum(r['persisted_blob'] is not None for r in records), 'source_bytes_read': bytes_read, 'unique_persisted_blobs': len(stored), 'failed_count': len(failed), 'failed_paths_first20': failed[:20], 'failed_paths_truncated': len(failed) > 20, 'receipt_sha256': sha(encoded), 'hash_scope': scope}
    finally: os.close(root)
