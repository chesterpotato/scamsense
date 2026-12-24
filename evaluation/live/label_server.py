#!/usr/bin/env python3
"""Label pages for the team on a shared workstation (Python 3.6+, standard library only).

Listens on 127.0.0.1 only: people reach it through `ssh -L`. Other accounts on the same
machine can connect to 127.0.0.1 too, so every page sits under its own random token and
everything else answers 404. Labels are saved to labels-<who>-of-<people>.json.
"""
import http.server
import json
import os
import re
import socketserver
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
NAMES = {'scam', 'gone', 'other', 'unsure'}
HOST = re.compile(r'^(127\.0\.0\.1|localhost):\d{1,5}$')
LOCK = threading.Lock()

os.umask(0o077)
with open(os.path.join(HERE, 'config.json'), encoding='utf-8') as f:
    CONFIG = json.load(f)
PEOPLE = {p['token']: p for p in CONFIG['pages']}


def labels_file(person):
    return os.path.join(HERE, 'labels-%d-of-%d.json' % (person['who'], CONFIG['people']))


def read_labels(person):
    try:
        with open(labels_file(person), encoding='utf-8') as f:
            return json.load(f)['labels']
    except FileNotFoundError:
        return {}


class Handler(http.server.BaseHTTPRequestHandler):
    timeout = 30

    def log_message(self, *args):  # request lines contain the tokens
        pass

    def reply(self, status, body=b'', kind='text/plain; charset=utf-8'):
        self.send_response(status)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.end_headers()
        self.wfile.write(body)

    def route(self):
        """(person, rest of the path), or (None, '') when host or token is wrong."""
        match = re.match(r'^/([0-9a-f]{32})/(labels)?$', self.path)
        if not HOST.match(self.headers.get('Host', '')) or not match:
            return None, ''
        return PEOPLE.get(match.group(1)), match.group(2) or ''

    def do_GET(self):
        person, rest = self.route()
        if person is None:
            return self.reply(404, b'not found')
        if rest == 'labels':
            with LOCK:
                body = json.dumps(read_labels(person)).encode()
            return self.reply(200, body, 'application/json')
        with open(os.path.join(HERE, 'page-%d.html' % person['who']), 'rb') as f:
            return self.reply(200, f.read(), 'text/html; charset=utf-8')

    def do_POST(self):
        person, rest = self.route()
        if person is None or rest != 'labels':
            return self.reply(404, b'not found')
        try:
            size = int(self.headers.get('Content-Length', ''))
            if self.headers.get('Content-Type') != 'application/json' or not 0 < size <= 100000:
                raise ValueError
            labels = json.loads(self.rfile.read(size).decode('utf-8'))
            allowed = set(person['ids'])
            if not isinstance(labels, dict) or any(k not in allowed or v not in NAMES for k, v in labels.items()):
                raise ValueError
        except (ValueError, TypeError):
            self.close_connection = True
            return self.reply(400, b'bad request')
        with LOCK:
            merged = read_labels(person)
            merged.update(labels)
            data = {'study': CONFIG['study'], 'people': CONFIG['people'], 'who': person['who'], 'labels': merged}
            target = labels_file(person)
            with open(target + '.tmp', 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2)
            os.replace(target + '.tmp', target)
        return self.reply(200, b'ok')


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == '__main__':
    Server(('127.0.0.1', CONFIG['port']), Handler).serve_forever()
