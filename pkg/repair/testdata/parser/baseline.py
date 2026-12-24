"""Seeded bug: a message is mistaken for proof of turn completion."""
import json
import sys

payload = json.load(sys.stdin)
message = None
for line in payload['stream'].splitlines():
    event = json.loads(line)
    if event.get('type') == 'item.completed':
        message = event['item'].get('text')
print(json.dumps({'status': 'completed', 'message': message}))
