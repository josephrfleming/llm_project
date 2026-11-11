"""Read-only capability probe: open/close libpcap on lo; never read packets or emit traffic."""
import ctypes
import ctypes.util
import json
import socket
from pathlib import Path

def probe():
    lib=ctypes.CDLL(ctypes.util.find_library('pcap'))
    lib.pcap_create.argtypes=[ctypes.c_char_p,ctypes.c_char_p];lib.pcap_create.restype=ctypes.c_void_p
    lib.pcap_set_snaplen.argtypes=[ctypes.c_void_p,ctypes.c_int]
    lib.pcap_set_timeout.argtypes=[ctypes.c_void_p,ctypes.c_int]
    lib.pcap_activate.argtypes=[ctypes.c_void_p];lib.pcap_activate.restype=ctypes.c_int
    lib.pcap_geterr.argtypes=[ctypes.c_void_p];lib.pcap_geterr.restype=ctypes.c_char_p
    lib.pcap_close.argtypes=[ctypes.c_void_p]
    err=ctypes.create_string_buffer(256);handle=lib.pcap_create(b'lo',err)
    result={'interface':'lo','packet_reads':0,'traffic_generated':0}
    if not handle:result.update(capture_available=False,diagnostic=err.value.decode())
    else:
        try:
            lib.pcap_set_snaplen(handle,65535);lib.pcap_set_timeout(handle,100)
            code=lib.pcap_activate(handle)
            result.update(capture_available=code>=0,pcap_activate_result=code,diagnostic=lib.pcap_geterr(handle).decode() if code<0 else 'OPEN_CLOSE_ONLY_NO_PACKET_READ')
        finally:lib.pcap_close(handle)
    return result
if __name__=='__main__':print(json.dumps(probe(),sort_keys=True))
