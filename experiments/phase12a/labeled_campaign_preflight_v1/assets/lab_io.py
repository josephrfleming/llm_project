"""Prospective loopback-only Phase12B helper. Phase12A permits --help and offline tests only."""
import argparse
import socket
import struct

NAMES={'phase11f-rule-test.example.invalid','phase12a-negative.example.invalid'}
def question(name,txid):
    if name not in NAMES:raise ValueError('unapproved name')
    return struct.pack('!6H',txid,0,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))+b'\0'+struct.pack('!2H',16,1)
def response(packet):
    if len(packet)<12:raise ValueError('short query')
    txid=struct.unpack('!H',packet[:2])[0]
    if packet not in [question(n,txid) for n in NAMES]:raise ValueError('unapproved question')
    return struct.pack('!6H',txid,0x8400,1,1,0,0)+packet[12:]+b'\xc0\x0c'+struct.pack('!HHIH',16,1,0,3)+b'\x02ok'
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--phase12b-authorized',action='store_true')
    p.add_argument('mode',choices=['tcp-server','tcp-client','dns-server','dns-client'])
    p.add_argument('--port',type=int,required=True);p.add_argument('--source-port',type=int)
    p.add_argument('--name');p.add_argument('--txid',type=int,default=12001)
    a=p.parse_args()
    if not a.phase12b_authorized:p.error('Phase12B authorization required; never run in Phase12A')
    allowed={53535} if a.mode.startswith('dns') else {65001,65002}
    if a.port not in allowed:p.error('unapproved destination')
    if a.mode.endswith('client') and not (41001<= (a.source_port or 0)<=43010):p.error('source port required')
    kind=socket.SOCK_DGRAM if a.mode.startswith('dns') else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET,kind) as s:
        s.settimeout(8 if a.mode.endswith('client') else 3600)
        if a.mode.endswith('server'):
            s.bind(('127.0.0.1',a.port))
            if a.mode=='tcp-server':
                s.listen(4)
                while True:
                    c,peer=s.accept()
                    with c:c.settimeout(8);c.sendall(b'ok\n')
                    print('completed',peer[1],flush=True)
            else:
                while True:
                    q,peer=s.recvfrom(512)
                    try:r=response(q)
                    except ValueError:continue
                    s.sendto(r,peer);print('completed',peer[1],flush=True)
        else:
            s.bind(('127.0.0.1',a.source_port))
            if a.mode=='tcp-client':
                s.connect(('127.0.0.1',a.port))
                if s.recv(3)!=b'ok\n':raise ValueError('action receipt invalid')
            else:
                q=question(a.name,a.txid);s.connect(('127.0.0.1',a.port));s.send(q)
                if s.recv(512)!=response(q):raise ValueError('action receipt invalid')
            print('ACTION_COMPLETED')
if __name__=='__main__':main()
