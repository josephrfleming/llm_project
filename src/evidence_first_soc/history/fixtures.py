"""Seeded inert external-style records. Truth never enters telemetry fields."""
import random
from datetime import datetime, timedelta, timezone

SEED = 6012026
SCALES = {'SMALL': 75, 'MEDIUM': 600, 'LARGE_FIXTURE': 5000}
TEMPLATES = dict(A='clear sequence and benign activity', B='independent simultaneous hosts',
 C='shared username, distinct principals', D='PID reuse without lifetime binding',
 E='shared destination, unrelated processes', F='uncalibrated cross-clock observations',
 G='below-threshold adjacent network observation', H='dense benign neighborhood',
 I='multiple alerts for one sequence', J='missing endpoint network telemetry')
BASE = datetime(2026, 1, 2, tzinfo=timezone.utc)


def generate(scenario, scale='SMALL'):
    rng = random.Random(SEED + ord(scenario))
    records, truth = [], []
    hid = f'HISTORY_{scenario}_{scale}'
    def add(source, row, episode, benign=False, required=False, causal=None, scope=None, clock='same sensor clock'):
        i = len(records)
        # Source-native record identity is ordinal, not an episode label.
        row = dict(row, **({'EventRecordID': str(i)} if source == 'sysmon' else {'id': str(i)}))
        records.append((source, row))
        truth.append(dict(history_id=hid, episode_id=episode, event_index=i, event_id=None,
          intended_episode_membership=episode, benign_background=benign, task_required=required,
          causal_relation=causal, expected_identity_scope=scope or 'machine GUID + process GUID; username alone insufficient',
          expected_clock_relationship=clock))
    def endpoint(code, sec, machine='m-1', **fields):
        return dict(EventID=code, Computer='host-'+machine, EventData=dict(UtcTime=(BASE+timedelta(seconds=sec)).isoformat(),
            MachineGuid=machine, BootId='boot-1', **fields))
    def seq(machine, episode, pid='p-1'):
        add('sysmon', endpoint(4624, 0, machine, TargetUserName='operator', TargetUserSid='sid-'+machine, TargetLogonId='logon-1'), episode)
        add('sysmon', endpoint(1, 2, machine, User='operator', UserSid='sid-'+machine, LogonId='logon-1', ProcessGuid=pid,
            Image='powershell.exe', CommandLine='powershell Invoke-WebRequest https://cdn.example.invalid/package'), episode, causal='authentication session -> process')
        if scenario != 'J':
            add('sysmon', endpoint(3, 4, machine, ProcessGuid=pid, DestinationIp='203.0.113.10', DestinationPort=443), episode, causal='process -> connection')
        add('sysmon', endpoint(11, 8, machine, ProcessGuid=pid, TargetFilename='C:\\Temp\\package.bin'), episode, required=True, causal='process -> file observation; outcome unverified')
    if scenario in 'ABHIJ':
        seq('m-1', 'episode-1')
        if scenario == 'B': seq('m-2', 'episode-2')
        if scenario == 'I':
            for i in range(5):
                add('suricata', dict(timestamp=(BASE+timedelta(seconds=4+i)).isoformat(), event_type='alert',flow_id=42,
                    src_ip='192.0.2.10',dest_ip='203.0.113.10',dest_port=443,
                    alert=dict(signature='ET POLICY Scripted HTTP client',signature_id=2000001+i,severity=2)), 'episode-1', required=True)
    elif scenario == 'C':
        for i in range(2):
            add('sysmon', endpoint(1, 2, 'm-'+str(i), User='operator', UserSid='sid-'+str(i),ProcessGuid='p-1'), 'episode-'+str(i))
            add('sysmon', endpoint(3, 4, 'm-'+str(i), ProcessGuid='p-1',DestinationIp='203.0.113.'+str(20+i)), 'episode-'+str(i))
    elif scenario == 'D':
        for j, start in enumerate((1,180)):
            add('sysmon', endpoint(1,start,ProcessId=42,Image='service.exe'), 'episode-'+str(j), scope='PID without start binding; do not equate lifetimes')
            add('sysmon', endpoint(3,start+1,ProcessId=42,DestinationIp='203.0.113.10'), 'episode-'+str(j), required=True, causal='generated same lifetime; telemetry lacks proof')
    elif scenario == 'E':
        for i in range(2):
            add('sysmon', endpoint(1,1,ProcessGuid='p-'+str(i), Image='curl.exe'), 'episode-'+str(i))
            add('sysmon', endpoint(3,2,ProcessGuid='p-'+str(i),DestinationIp='203.0.113.10'), 'episode-'+str(i))
    elif scenario in 'FG':
        add('sysmon', endpoint(1,1,ProcessGuid='p-1',Image='curl.exe',CommandLine='curl https://cdn.example.invalid/package'), 'episode-1')
        if scenario == 'F':
            add('zeek', dict(ts=(BASE+timedelta(seconds=1)).timestamp(),_path='conn',uid='C42',**{'id.orig_h':'192.0.2.10','id.resp_h':'203.0.113.10','id.resp_p':443}), 'episode-1', required=True, clock='cross-clock order unresolved')
        else:
            add('sysmon', endpoint(3,2,DestinationIp='203.0.113.10'), 'episode-1', required=True, causal='generated process connection with absent process binding')
    # Relevant weak adjacent observations compete with benign administrative/auth noise.
    if scenario == 'H':
        for i in range(30):
            add('sysmon', endpoint(3,10+i,DestinationIp='203.0.113.10'), 'episode-1', required=i<5, causal='generated adjacent flow, binding omitted')
    while len(records) < SCALES[scale]:
        i = len(records); kind=i%8
        # H has 60 dense confounders; remaining history spans hours on many hosts.
        sec = 15+i%60 if scenario == 'H' and i<100 else 600+i*3
        machine = 'm-1' if scenario == 'H' and i<100 else 'office-'+str(i%12)
        ep = 'background-'+str(i)
        if kind < 5:
            code = (1,3,22,11,4625)[kind]
            fields = dict(ProcessGuid='routine-'+str(i), User='operator', Image='powershell.exe',
                CommandLine='powershell Get-Service', DestinationIp='203.0.113.'+str(rng.choice([10,30,40])),
                DestinationPort=443, QueryName='updates.example.invalid',TargetFilename='C:\\Logs\\service.log')
            if code == 4625: fields.update(TargetUserName='operator')
            add('sysmon',endpoint(code,sec,machine,**fields),ep,True)
        elif kind == 5:
            add('zeek',dict(ts=(BASE+timedelta(seconds=sec)).timestamp(),_path='conn',uid='C'+str(i),
                **{'id.orig_h':'192.0.2.'+str(i%200+1),'id.resp_h':'203.0.113.10','id.resp_p':443}),ep,True)
        elif kind == 6:
            add('suricata',dict(timestamp=(BASE+timedelta(seconds=sec)).isoformat(),event_type='dns',flow_id=i,
                dns=dict(rrname='updates.example.invalid')),ep,True)
        else:
            add('wazuh',dict(timestamp=(BASE+timedelta(seconds=sec)).isoformat(),rule=dict(id='550',description='Service restarted'),
                agent=dict(id=str(i%12)),full_log='Service entered running state'),ep,True)
    return records, truth
