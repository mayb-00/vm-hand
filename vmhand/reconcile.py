"""Bounded, local reconciliation of explicit request IDs. Never list a ledger or query a VM."""
from .policy import Denied, TOKEN, require


def reconcile(engine, vm, request_ids):
    require(type(request_ids) is list and 1 <= len(request_ids) <= 64 and
            all(isinstance(key, str) and TOKEN.fullmatch(key) for key in request_ids) and
            len(set(request_ids)) == len(request_ids), 'invalid_request_set')
    engine.policy.current()
    _, hold = engine.paths(vm, request_ids[0])

    def snapshot():
        held = hold.exists()
        rows = []
        for key in request_ids:
            try:
                rows.append(engine.receipt(vm, key))
            except Denied as exc:
                rows.append(dict(request_id=key, reason=str(exc)))
            except OSError:
                rows.append(dict(request_id=key, reason='receipt_unavailable'))
        require(held == hold.exists() and all(row.get('held', held) == held for row in rows), 'ledger_changed')
        return held, rows

    held, rows = snapshot()
    require((held, rows) == snapshot(), 'ledger_changed')
    engine.policy.current()
    results = []
    counts = {}
    for row in rows:
        item = {key: row[key] for key in ('request_id', 'stage', 'action', 'scope', 'guest', 'reason') if key in row}
        if row.get('scope') == 'bound' and row.get('stage') in ('verified', 'cold_verified'):
            action = row['action']
            counts[action] = counts.get(action, 0) + 1
            if action == 'tools_window':
                item['summary_available'] = 'window' in row
        else:
            item['review'] = True
        results.append(item)
    verified = sum(counts.values())
    status = 'review' if held or verified != len(results) else 'receipts_verified'
    return dict(vm=vm, status=status, held=held, verified=verified, counts=counts,
                results=results, current_power='not_tested', dispatched=False)
