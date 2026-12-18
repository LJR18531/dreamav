from dreamav.network import wfp
print(wfp.block('203.0.113.251',443,'TCP','Outbound','','debug'))
p=wfp._run("$rules=Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like 'DreamAV-WFP-*' } | Select-Object DisplayName,Enabled,Direction,Action | ConvertTo-Json -Compress; $rules")
print('rc',p.returncode); print('out',repr(p.stdout)); print('err',repr(p.stderr))
print(wfp.list_rules())
print(wfp.unblock('DreamAV-WFP-debug'))
