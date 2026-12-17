# An SSDP (UPnP) device of the v1.4 trials' network: answers an M-SEARCH on 239.255.255.250:1900 with its
# description's address, and serves that description (a NAS's friendly name) on port 8080.
import http.server
import socket
import struct
import sys
import threading

addr = sys.argv[1]
desc = (b'<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
        b'<deviceType>urn:schemas-upnp-org:device:Basic:1</deviceType><friendlyName>NAS E2E</friendlyName>'
        b'<manufacturer>E2E</manufacturer><modelName>Trial NAS</modelName></device></root>')


class Desc(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/xml')
        self.send_header('Content-Length', str(len(desc)))
        self.end_headers()
        self.wfile.write(desc)


threading.Thread(target=http.server.HTTPServer((addr, 8080), Desc).serve_forever, daemon=True).start()

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('', 1900))
s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
             struct.pack('4s4s', socket.inet_aton('239.255.255.250'), socket.inet_aton(addr)))
while True:
    data, peer = s.recvfrom(2048)
    if data.startswith(b'M-SEARCH'):
        reply = ('HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\n'
                 f'LOCATION: http://{addr}:8080/desc.xml\r\nSERVER: E2E/1.0 UPnP/1.0\r\n'
                 'ST: upnp:rootdevice\r\nUSN: uuid:e2e-nas::upnp:rootdevice\r\n\r\n')
        s.sendto(reply.encode(), peer)
        print('ssdp: answered', peer, flush=True)
