#!/usr/bin/env python3
"""Fixture-only transparent TCP relay; cut the selected client-to-etcd link.

No application responses or TLS termination. Closing real sockets simulates
loss of transport connectivity while real etcd members remain healthy.
"""
import select
import socket
import threading
from urllib.parse import urlsplit


class Gate:
    def __init__(self,endpoint):
        u=urlsplit(endpoint)
        assert u.scheme=='https' and u.hostname=='127.0.0.1' and u.port
        self.backend=(u.hostname,u.port)
        self.listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.listener.bind(('127.0.0.1',0));self.listener.listen(32);self.listener.settimeout(.2)
        self.endpoint=f'https://127.0.0.1:{self.listener.getsockname()[1]}'
        self.lock=threading.Lock();self.blocked=False;self.stopped=False;self.connections=set();self.workers=set()
        self.thread=threading.Thread(target=self.accept,daemon=True);self.thread.start()

    def accept(self):
        while not self.stopped:
            try: source,_=self.listener.accept()
            except socket.timeout:continue
            except OSError:return
            with self.lock:
                if self.blocked or self.stopped or len(self.workers)>=32:source.close();continue
                worker=threading.Thread(target=self.forward,args=(source,),daemon=True);self.workers.add(worker);worker.start()

    def forward(self,source):
        target=None
        try:
            source.settimeout(2)
            target=socket.create_connection(self.backend,timeout=2);target.settimeout(2)
            with self.lock:
                if self.blocked or self.stopped:return
                self.connections.add((source,target))
            while not self.stopped and not self.blocked:
                ready,_,_=select.select((source,target),(),(),.2)
                for s in ready:
                    data=s.recv(65536)
                    if not data:return
                    (target if s is source else source).sendall(data)
        except OSError:pass
        finally:
            with self.lock:
                self.connections.discard((source,target));self.workers.discard(threading.current_thread())
            source.close()
            if target is not None:target.close()

    def cut(self):
        with self.lock:
            self.blocked=True
            for pair in list(self.connections):
                for s in pair:
                    try:s.shutdown(socket.SHUT_RDWR)
                    except OSError:pass

    def heal(self):
        with self.lock:
            assert not self.stopped
            self.blocked=False

    def close(self):
        self.cut();self.stopped=True;self.listener.close();self.thread.join(timeout=2)
        with self.lock: workers=list(self.workers)
        for w in workers:w.join(timeout=3)
        assert not any(w.is_alive() for w in workers),'fixture relay leaked worker'
