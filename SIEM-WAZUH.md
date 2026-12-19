# Network Guardian / Wazuh integration

Network Guardian writes real collection, asset-alert and assessment records as
one JSON object per line to `reports/guardian_events.jsonl` when the GUI's SIEM
checkbox is enabled. Nothing is sent directly to a remote service. The file
contains private network identifiers. Only forward it to an authorised SIEM.

## Configure the agent

1. Install and enrol the Wazuh agent in your authorised lab manager first.
2. Enable JSONL in Network Guardian and perform a live collection. Verify the
   file exists locally. The GUI's SIEM tab shows the exact path and config.
3. In the agent's `ossec.conf`, add this block inside `<ossec_config>` using the
   actual full path from the GUI, with appropriate file permissions for the
   agent service. Do not replace the entire configuration.

```xml
<localfile>
  <location>C:\Path\To\Day-01-Network-Guardian\reports\guardian_events.jsonl</location>
  <log_format>json</log_format>
</localfile>
```

4. Restart the Wazuh agent according to its official documentation. Generate a
   new live collection after enabling the agent. Verify ingestion on the manager.
5. If needed, add the example rules below to the manager's custom rules file
   (check IDs for conflicts and adjust for your installation). Test with
   `wazuh-logtest` using a locally copied event, then restart the manager per
   your lab change process. These are example rules, not deployed or tested
   against a running Wazuh installation.

```xml
<group name="network_guardian,">
  <rule id="110500" level="3">
    <decoded_as>json</decoded_as>
    <field name="integration">^network_guardian$</field>
    <description>Network Guardian observation</description>
  </rule>
  <rule id="110501" level="6">
    <if_sid>110500</if_sid>
    <field name="event_type">^asset_alert$</field>
    <description>Network Guardian asset discrepancy — investigate</description>
  </rule>
  <rule id="110502" level="5">
    <if_sid>110500</if_sid>
    <field name="event_type">^assessment$</field>
    <description>Network Guardian assessment candidate — verify</description>
  </rule>
</group>
```

Validate JSON parsing, timestamp handling, event routing, rules and dashboard
visibility; an appended local log is not proof of SIEM ingestion. Configure
retention and access controls, and deduplicate recurring observations according
to the SOC's policy. Do not classify these alerts as confirmed incidents.

Official reference: https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html
