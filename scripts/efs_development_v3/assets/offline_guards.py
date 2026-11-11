"""Trusted acceptance guard; unavailable to worker edits. Boundaries use fakes."""
import pytest
@pytest.fixture(autouse=True)
def no_native_effects(monkeypatch):
    import ctypes,os,socket,subprocess
    def forbidden(*a,**kw):pytest.fail('forbidden native/system/network boundary reached')
    monkeypatch.setattr(ctypes,'CDLL',forbidden)
    monkeypatch.setattr(socket,'socket',forbidden);monkeypatch.setattr(socket,'create_connection',forbidden)
    for name in ['setns','unshare','system','kill','killpg']:
        if hasattr(os,name):monkeypatch.setattr(os,name,forbidden)
    for name in ['Popen','run','call','check_call','check_output']:monkeypatch.setattr(subprocess,name,forbidden)
