#!/usr/bin/env python3
"""Actual loopback TCP cut/heal test only; not an HA result."""
from pathlib import Path
import runpy
import socket
import socketserver
import threading
import unittest

Gate=runpy.run_path(str(Path(__file__).with_name('ha-transport-gate.py')))['Gate']


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data=self.request.recv(4096)
            if not data:return
            self.request.sendall(data)


class TransportGateTest(unittest.TestCase):
    def test_existing_and_new_connections_cut_then_heal(self):
        with socketserver.ThreadingTCPServer(('127.0.0.1',0),Echo) as backend:
            backend.daemon_threads=True
            t=threading.Thread(target=backend.serve_forever,daemon=True);t.start()
            gate=Gate('https://127.0.0.1:'+str(backend.server_address[1]))
            port=int(gate.endpoint.rsplit(':',1)[1]);args=('127.0.0.1',port)
            try:
                with socket.create_connection(args,timeout=2) as existing:
                    existing.sendall(b'synthetic-transport-probe');self.assertEqual(existing.recv(64),b'synthetic-transport-probe')
                    gate.cut()
                    try: closed=existing.recv(64)==b''
                    except (ConnectionResetError,BrokenPipeError):closed=True
                    self.assertTrue(closed)
                with socket.create_connection(args,timeout=2) as blocked:
                    try:blocked.sendall(b'blocked');closed=blocked.recv(64)==b''
                    except (ConnectionResetError,BrokenPipeError):closed=True
                    self.assertTrue(closed)
                gate.heal()
                with socket.create_connection(args,timeout=2) as healed:
                    healed.sendall(b'healed');self.assertEqual(healed.recv(64),b'healed')
            finally:gate.close();backend.shutdown();t.join(timeout=2)

if __name__=='__main__':unittest.main()
