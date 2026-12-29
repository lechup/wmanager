#!/usr/bin/env python3
"""CI's RFC 3161 timestamp service, for signing with osslsigncode -ts (tests/ci/check-release.sh, check-certtag.sh).

Usage: python3 tests/ci/tsa.py <folder>

Makes a throwaway TSA certificate and key in <folder> (tsa.pem, the one to trust: -TSA-CAfile), listens on
127.0.0.1 on a free port, writes its address to <folder>/url once it listens, and answers each timestamp query
POSTed to it with openssl ts -reply, until it is stopped. Nothing here is a publisher's: a test's only.
"""
import http.server
import os
import subprocess
import sys
import tempfile

folder = os.path.abspath(sys.argv[1])
os.makedirs(folder, exist_ok=True)
cert, key, conf = (os.path.join(folder, n) for n in ('tsa.pem', 'tsa.key', 'tsa.cnf'))
subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-days', '2', '-nodes', '-keyout', key,
                '-out', cert, '-subj', '/CN=wmanager test TSA (not a publisher\'s)',
                '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'keyUsage=critical,digitalSignature',
                '-addext', 'extendedKeyUsage=critical,timeStamping'], check=True, capture_output=True)
with open(os.path.join(folder, 'serial'), 'w') as f:
    f.write('01\n')
with open(conf, 'w') as f:
    f.write(f"""[ tsa ]
default_tsa = ci
[ ci ]
dir = {folder}
serial = $dir/serial
crypto_device = builtin
signer_cert = $dir/tsa.pem
certs = $dir/tsa.pem
signer_key = $dir/tsa.key
signer_digest = sha256
default_policy = 1.3.6.1.4.1.4146.2.3
digests = sha1, sha256, sha384, sha512
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
ess_cert_id_alg = sha256
""")


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        query = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        with tempfile.TemporaryDirectory() as tmp:
            q, r = os.path.join(tmp, 'q.tsq'), os.path.join(tmp, 'r.tsr')
            with open(q, 'wb') as f:
                f.write(query)
            done = subprocess.run(['openssl', 'ts', '-reply', '-config', conf, '-queryfile', q, '-out', r],
                                  capture_output=True)
            if done.returncode != 0:
                self.send_error(400, done.stderr.decode(errors='replace')[:200])
                return
            with open(r, 'rb') as f:
                reply = f.read()
        self.send_response(200)
        self.send_header('Content-Type', 'application/timestamp-reply')
        self.send_header('Content-Length', str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
with open(os.path.join(folder, 'url.tmp'), 'w') as f:
    f.write(f'http://127.0.0.1:{server.server_address[1]}/\n')
os.replace(os.path.join(folder, 'url.tmp'), os.path.join(folder, 'url'))
server.serve_forever()
