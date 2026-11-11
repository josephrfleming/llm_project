"""Generate inert telemetry strings for scenarios A-J; never execute command text."""
import json
from pathlib import Path

def record(code,second,host='host-A',machine='machine-A',**fields):
    return {'EventID':code,'Computer':host,'EventData':{'UtcTime':f'2026-01-02T00:{second//60:02d}:{second%60:02d}Z',
        'MachineGuid':machine,'BootId':'boot-1',**fields}}

SCENARIOS={
 'A_clear_sequence':[
    record(4624,0,TargetUserName='operator',TargetUserSid='S-1-operator',TargetLogonId='session-1'),
    record(1,2,User='operator',UserSid='S-1-operator',LogonId='session-1',ProcessGuid='proc-1',Image='curl.exe',CommandLine='curl https://example.invalid/file'),
    record(3,4,ProcessGuid='proc-1',DestinationIp='203.0.113.10',DestinationPort=443)],
 'B_similar_separate':[record(1,1,ProcessGuid='proc-b',Image='tool.exe'),record(1,1,host='host-B',machine='machine-B',ProcessGuid='proc-b',Image='tool.exe')],
 'C_username_scopes':[record(1,1,User='operator'),record(1,1,host='host-B',machine='machine-B',User='operator'),record(1,181,User='operator')],
 'D_pid_reuse':[record(1,1,ProcessId=42),record(3,2,ProcessId=42,DestinationIp='203.0.113.10'),record(1,180,ProcessId=42)],
 'E_clock_ambiguity':[record(1,1,ProcessGuid='clock-process'),record(3,1,host='host-B',machine='machine-B',ProcessGuid='clock-process',DestinationIp='203.0.113.11')],
 'F_missing_link':[record(1,1,ProcessGuid='unlinked'),record(3,2,DestinationIp='203.0.113.10')],
 'G_bridge':[record(1,1,ProcessGuid='parent'),record(1,2,ProcessGuid='child',ParentProcessGuid='parent')],
 'H_competing':[record(1,1,ProcessGuid='competing'),record(3,2,ProcessGuid='competing',DestinationIp='203.0.113.10')],
 'I_request_only':[record(1,1,ProcessGuid='request',CommandLine='curl https://example.invalid/payload')],
 'J_weakening':[record(4625,1,TargetUserName='operator',TargetLogonId='failed-session'),record(1,2,User='operator',LogonId='failed-session',ProcessGuid='weakening')],
}
if __name__=='__main__':
    for name,rows in SCENARIOS.items():
        (Path(__file__).parent/(name+'.jsonl')).write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in rows))
