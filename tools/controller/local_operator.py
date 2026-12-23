"""Explicit development-only task approval helper.

This is a deliberate local stand-in for a trusted human confirmation service.
It never runs as part of the daemon and cannot be called through the socket.
It prints only a grant identifier/expiry, never the signed record or key.
"""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

import execution_plan
from tools.controller.approval import ApprovalError, ApprovalAuthority
from .local_runtime import load_local_config


def _envelope(success, data, errors=()):
    return {'success': bool(success), 'run_id': None, 'data': data,
            'warnings': [], 'errors': list(errors)}


def _error(code, message):
    print(json.dumps(_envelope(False, {}, [{'code': code, 'message': message}]),
                     sort_keys=True))
    return 3


def main(argv=None):
    parser = argparse.ArgumentParser(prog='rtc-local-development-approval')
    sub = parser.add_subparsers(dest='command', required=True)
    grant = sub.add_parser('grant')
    grant.add_argument('--config', required=True)
    grant.add_argument('--plan', required=True)
    grant.add_argument('--actions', required=True,
                       help='comma-separated L1 actions: build,test,collect_metrics')
    grant.add_argument('--expires-in-seconds', type=int)
    grant.add_argument('--principal')
    args = parser.parse_args(argv)
    try:
        config = load_local_config(args.config)
        plan = execution_plan.load_plan(args.plan)
        expected = execution_plan.plan_path(config['run_dir'],
                                             execution_plan.plan_id(plan))
        if os.path.realpath(str(expected)) != os.path.realpath(args.plan):
            return _error('PLAN_NOT_IN_RUN', 'plan is not stored for the configured run')
        if plan['run_id'] != config['run_id']:
            return _error('PLAN_NOT_IN_RUN', 'plan run does not match configuration')
        actions = [part.strip() for part in args.actions.split(',')]
        if not actions or any(not item for item in actions):
            return _error('INVALID_ACTIONS', 'development grant actions are invalid')
        principal = args.principal if args.principal is not None else config['principal']
        if principal != config['principal']:
            return _error('PRINCIPAL_MISMATCH', 'development principal must match configuration')
        ttl = args.expires_in_seconds
        if ttl is None:
            ttl = config['expires_in_seconds']
        if not isinstance(ttl, int) or ttl < 1 or ttl > config['expires_in_seconds']:
            return _error('INVALID_EXPIRY', 'development grant expiry exceeds configuration')
        now = int(time.time())
        authority = ApprovalAuthority(
            store_dir=str(Path(config['state_dir']) / 'approvals'),
            workspace_root=config['workspace_root'])
        record = authority.issue_grant(
            plan, principal=principal, actions=actions, issued_at=now,
            expires_at=now + ttl)
        print(json.dumps(_envelope(True, {
            'grant_id': record['grant_id'], 'issued_at': record['issued_at'],
            'expires_at': record['expires_at'],
            'development_only': True}), sort_keys=True))
        return 0
    except Exception as exc:
        code = getattr(exc, 'code', None)
        if not isinstance(code, str):
            code = 'APPROVAL_FAILED'
        return _error(code, 'development grant was not issued')


if __name__ == '__main__':
    raise SystemExit(main())
