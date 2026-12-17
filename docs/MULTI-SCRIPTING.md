# NetCmd - Multi Scripting (v19.7)

NetCmd > Scripting > **Multi Scripting** (admins) runs ONE script on several devices, each block on
its own device, in a defined order. Common Scripting stays the page for "the same commands on the
selected devices".

## Directives

A directive is alone on its line, between braces, case-insensitive.

| Directive | Effect |
| --- | --- |
| `{Conn x}` | Opens a block on device `x` (IP address, LibreNMS display name, sysName or hostname). Blocks written with `{Conn}` run one after the other. |
| `{nConn x}` | Same, in stage `n` (`{1Conn a}`, `{1Conn b}`, `{2Conn c}`): the blocks of one stage run in parallel, the stages one after the other. |
| `{Wait n}` | Pauses `n` seconds (maximum 3600). Inside a block: in the device session; after the last command of a block: before the next block or stage. |
| `{Set var=value}` | Declares a variable; `{var}` is then replaced by its value everywhere in the script. |

Only the variables declared with `{Set}` are replaced: other braces (RouterOS scripts for example)
are sent as typed. Typing `{Conn` in the editor opens the list of the LibreNMS devices.

## Run

1. Write or load a script (Scripts Library, tag `multi`), click **Preview**.
2. The preview shows the plan (stage, device, protocol, commands) and one field per variable: change
   the values and **Update preview** to reuse the same script with other values (VLAN, port, ...).
3. One login for all the devices, tick the confirmation, **Run**. Run is disabled while the script
   has errors (unknown device, directive outside a block, more than 200 blocks).
4. Results page: one row per block with its stage, status and transcript. When a block fails, the
   next stage waits 5 seconds with a **Cancel** button; without cancel, the run continues.

## Example

```
{Set vlan=120}
{1Conn SW-CORE-1}
show vlan id {vlan}
{1Conn SW-CORE-2}
show vlan id {vlan}
{Wait 5}
{2Conn SW-ACCESS-3}
show interfaces status | include {vlan}
```

Scripts are saved in the Scripts Library ("Use in Multi Scripting" / "Use in Common Scripting").
