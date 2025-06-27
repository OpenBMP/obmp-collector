# Message Bus API Specification

> #### Current Version 1.8 (JSON Output Update)


## Version Changes

### Changes in 1.8
    * **Data Format Change**: Parsed messages are now output in JSON format instead of TSV. For messages containing multiple records (e.g., `unicast_prefix`, `ls_node`), the data payload consists of newline-delimited JSON objects (NDJSON).
    * All object schemas updated to reflect JSON structure.

### Changes in 1.7
    * Added BGP Large Communities support (RFC8092)
        * **base_attribute** field `Large Community List` added.
        * **unicast_prefixes** field `Large Community List` added.
        * **l3vpn** field `Large Community List` added.
        * **evpn** field `Large Community List` added.

### Changes in 1.6
* **peer**
    * Added three new fields per [draft-ietf-grow-bmp-loc-rib](https://tools.ietf.org/html/draft-ietf-grow-bmp-local-rib-00):
       * `isLocRib`  - Boolean to indicate if the peer is for local RIB.
       * `isLocRibFiltered` - Boolean to indicate if local rib is filtered in some way.
       * `Table Name` - Peer table/VRF name. This is the name of the table/vrf for the RD. This is only in PEER UP.
* Message Headers
    * **T** header with the value of **message object type** has been added.

*(Older changes omitted for brevity in this example, but would be retained in a real update)*

Types of Message Feeds
----------------------
Currently there are two feeds available.

### 1) Parsed Messages

* Parsed messages are BMP and BGP messages parsed in a format that can be consumed by most analytics.
* Messages have two parts:
    * Headers (as before)
    * Data
* Data is conveyed in **JSON** format.
* For messages that can contain multiple records (e.g., `unicast_prefix`, `l3vpn`, `evpn`, `ls_node`, `ls_link`, `ls_prefix`), the data payload will consist of newline-delimited JSON objects (NDJSON), where each line is a complete JSON object representing one record.
* Hash ID's are used to correlate related records between objects.

#### Topic Name Structure

**<font style="margin-left:50px" color="blue">openbmp</font>.<font color="darkgreen">parsed</font>.<font color="grey">{object}</font>**


### 2) BMP RAW Messages

* BMP RAW feed is a **binary RAW BMP feed** from the router. No filtering or alteration is performed.
* Each Kafka message is a **complete** BMP message, including all BGP data that goes along with that message.
* (This feed type remains unchanged by the JSON conversion for parsed messages).

#### Topic Name Structure

**<font style="margin-left:50px" color="blue">openbmp</font>.<font color="darkgreen">bmp_raw</font>**


### Headers (For Parsed Messages)
* Message consists of **HEADERS** and **DATA**.
* The first double newline **"<font color="blue">\\n\\n</font>"** indicates end of headers and beginning of data.
* Header syntax is **VARIABLE**: **VALUE**.
* Order of headers does not matter.
* Variables are case insensitive.
* Only mandatory header is (**V: 1.8**). *(Version updated)*

*See message API details for the list of headers that will be included*

Message API: Parsed Data
------------------------

### Headers

Header | Value | Description
--------|-------|-------------
**V**| 1.8 | Schema version (updated to reflect JSON change)
**C\_HASH\_ID** | string | Collector Hash Id
**T** | string | Message object type (e.g., 'collector', 'router', 'peer', etc. as defined in `KafkaTopicSelector.h`)
**L** | number | Length of the data payload (JSON or NDJSON string) in bytes
**R** | number | Number of records in the data payload (for NDJSON, this is the number of lines/objects; for single JSON, this is 1)

### Data
Data is formatted as JSON.
* For topics that convey multiple records within a single Kafka message (e.g., `unicast_prefix`, `l3vpn`, `evpn`, `ls_node`, `ls_link`, `ls_prefix`), the payload consists of multiple JSON objects, each on its own line, separated by a newline character (`\n`). This is known as **newline-delimited JSON (NDJSON)**. Each JSON object represents one record.
* For topics that convey a single record per message (e.g., `collector`, `router`, `peer`, `base_attribute`, `bmp_stat`), the payload is a single JSON object.
* The `Action` key is always present in the JSON object(s) and defines how to handle the data (e.g., "add", "del", "started").
* Timestamps are always from the BMP header if non-zero. If zero, the timestamp will be from the collector from when the message was received. Timestamps include microseconds and should be in UTC.
* Both reachable and withdraw NLRI maybe within the same message. Order of the records (and sequence number) indicate which comes first.

---

### Object: <font color="blue">collector</font> (`openbmp.parsed.collector`)
Collector details. Payload is a single JSON object.

**JSON Keys:**
*   `Action` (String): Event type: "started", "change", "heartbeat", "stopped".
*   `Sequence` (Number): 64-bit unsigned sequence number.
*   `Admin Id` (String): Administrative ID of the collector.
*   `Hash` (String): MD5 Hash ID for this collector.
*   `Routers` (String): Comma-delimited list of connected router IP addresses.
*   `Router Count` (Number): Count of active/connected routers.
*   `Timestamp` (String): Event timestamp in "YYYY-MM-DD HH:MM:SS.ffffff" format (UTC).

**Example:**
```json
{
  "Action": "started",
  "Sequence": 1,
  "Admin Id": "collector-hostname",
  "Hash": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
  "Routers": "10.0.0.1,10.0.0.2",
  "Router Count": 2,
  "Timestamp": "2023-10-27 10:00:00.123456"
}
```

---

### Object: <font color="blue">router</font> (`openbmp.parsed.router`)
One or more BMP routers. Payload is a single JSON object.

**JSON Keys:**
*   `Action` (String): Event type: "first" (initial connection), "init" (initiation message received), "term" (termination).
*   `Sequence` (Number): 64-bit unsigned sequence number.
*   `Name` (String): String name of router (from BMP init message or DNS PTR).
*   `Hash` (String): MD5 Hash ID for this router.
*   `IP Address` (String): Printed form of the router source IP address.
*   `Description` (String): BMP init message description (newlines/tabs escaped as `\\n`/` `).
*   `Term Code` (Number): BMP termination code (present on "term").
*   `Term Reason` (String): BMP termination reason text (present on "term").
*   `Init Data` (String): BMP initiation data (present on "init", newlines/tabs escaped).
*   `Term Data` (String): BMP termination data (present on "term", newlines/tabs escaped).
*   `Timestamp` (String): Event timestamp.
*   `BGP-ID` (String): Printed form of the router local BGP ID.

**Example ("init"):**
```json
{
  "Action": "init",
  "Sequence": 1,
  "Name": "router1.example.com",
  "Hash": "b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4",
  "IP Address": "10.0.0.1",
  "Description": "Router 1 SysDescr",
  "Term Code": null,
  "Term Reason": null,
  "Init Data": "Initiation data here",
  "Term Data": null,
  "Timestamp": "2023-10-27 10:01:00.234567",
  "BGP-ID": "1.1.1.1"
}
```

---

### Object: <font color="blue">peer</font> (`openbmp.parsed.peer`)
One or more BGP peers. Payload is a single JSON object. Fields vary based on `Action`.

**Common JSON Keys:**
*   `Action` (String): "first", "up", "down".
*   `Sequence` (Number): Sequence number.
*   `Hash` (String): MD5 Hash ID for this peer.
*   `Router Hash` (String): Hash ID of the router this peer belongs to.
*   `Name` (String): String name of peer (from BMP or DNS).
*   `Remote BGP-ID` (String): Peer's BGP ID.
*   `Router IP` (String): BMP router's source IP address.
*   `Timestamp` (String): Event timestamp.
*   `Remote ASN` (Number): ASN of the peer.
*   `Remote IP` (String): IP address of the peer.
*   `Peer RD` (String): Route Distinguisher of the peer.
*   `isL3VPN` (Boolean): True if L3VPN peer.
*   `isPrePolicy` (Boolean): True if pre-policy.
*   `isIPv4` (Boolean): True if IPv4 peer.
*   `isLocRib` (Boolean): True if Local RIB.
*   `isLocRibFiltered` (Boolean): True if Local RIB is filtered.
*   `Table Name` (String): VRF/Table name (present on "up").

**Keys for `Action: "up"` (in addition to common keys):**
*   `Remote Port` (Number): Peer TCP port.
*   `Local ASN` (Number): Local ASN used by the router.
*   `Local IP` (String): Local IP address for the peer connection.
*   `Local Port` (Number): Local TCP port.
*   `Local BGP-ID` (String): Local BGP ID for the BMP router.
*   `Info Data` (String): BMP Peer UP message informational data (escaped).
*   `Sent Capabilities` (String): Advertised capabilities.
*   `Received Capabilities` (String): Received capabilities.
*   `Remote Holddown` (Number): Received holddown time.
*   `Local Holddown` (Number): Advertised holddown time.

**Keys for `Action: "down"` (in addition to common keys):**
*   `BMP Reason` (Number): BMP reason code for peer down.
*   `BGP Error Code` (Number): BGP notification error code.
*   `BGP Error Subcode` (Number): BGP notification error subcode.
*   `Error Text` (String): Short description of the notification error.

**Example (`Action: "up"`):**
```json
{
  "Action": "up",
  "Sequence": 1,
  "Hash": "c1d2e3f4a5b6c1d2e3f4a5b6c1d2e3f4",
  "Router Hash": "b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4",
  "Name": "peer1.example.com",
  "Remote BGP-ID": "2.2.2.2",
  "Router IP": "10.0.0.1",
  "Timestamp": "2023-10-27 10:02:00.345678",
  "Remote ASN": 65001,
  "Remote IP": "10.0.0.2",
  "Peer RD": "65000:123",
  "isL3VPN": false,
  "isPrePolicy": true,
  "isIPv4": true,
  "isLocRib": false,
  "isLocRibFiltered": false,
  "Table Name": "global",
  "Remote Port": 179,
  "Local ASN": 65000,
  "Local IP": "10.0.0.1",
  "Local Port": 54321,
  "Local BGP-ID": "1.1.1.1",
  "Info Data": "Some informational data",
  "Sent Capabilities": "...",
  "Received Capabilities": "...",
  "Remote Holddown": 180,
  "Local Holddown": 180
}
```

---

### Object: <font color="blue">bmp\_stat</font> (`openbmp.parsed.bmp_stat`)
BMP statistics report. Payload is a single JSON object.

**JSON Keys:**
*   `Action` (String): Always "add".
*   `Sequence` (Number): Sequence number.
*   `Router Hash` (String): Hash ID of the router.
*   `Router IP` (String): Router BMP source IP.
*   `Peer Hash` (String): Hash ID of the peer.
*   `Peer IP` (String): Peer remote IP.
*   `Peer ASN` (Number): Peer remote ASN.
*   `Timestamp` (String): Timestamp of the report.
*   `Prefixes Rejected` (Number): Count of prefixes rejected.
*   `Known Dup Prefixes` (Number): Count of known duplicate prefixes.
*   `Known Dup Withdraws` (Number): Count of known duplicate withdraws.
*   `Invalid Cluster List` (Number): Updates invalid by cluster list.
*   `Invalid As Path` (Number): Updates invalid by AS Path loop.
*   `Invalid Originator Id` (Number): Updates invalid by originator ID.
*   `Invalid As Confed` (Number): Updates invalid by AS confederation loop.
*   `Prefixes Pre-Policy` (Number): Count of pre-policy Adj-RIB-In prefixes.
*   `Prefixes Post-Policy` (Number): Count of post-policy Adj-RIB-In prefixes (often Loc-RIB count).

**Example:**
```json
{
  "Action": "add",
  "Sequence": 1,
  "Router Hash": "b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4",
  "Router IP": "10.0.0.1",
  "Peer Hash": "c1d2e3f4a5b6c1d2e3f4a5b6c1d2e3f4",
  "Peer IP": "10.0.0.2",
  "Peer ASN": 65001,
  "Timestamp": "2023-10-27 10:05:00.456789",
  "Prefixes Rejected": 10,
  "Known Dup Prefixes": 5,
  "Known Dup Withdraws": 2,
  "Invalid Cluster List": 0,
  "Invalid As Path": 1,
  "Invalid Originator Id": 0,
  "Invalid As Confed": 0,
  "Prefixes Pre-Policy": 10000,
  "Prefixes Post-Policy": 9500
}
```

---

### Object: <font color="blue">base\_attribute</font> (`openbmp.parsed.base_attribute`)
BGP path attributes. Payload is a single JSON object.

**JSON Keys:**
*   `Action` (String): Always "add".
*   `Sequence` (Number): Sequence number.
*   `Hash` (String): MD5 Hash ID of this attribute set.
*   `Router Hash` (String): Router's hash ID.
*   `Router IP` (String): Router's IP.
*   `Peer Hash` (String): Peer's hash ID.
*   `Peer IP` (String): Peer's IP.
*   `Peer ASN` (Number): Peer's ASN.
*   `Timestamp` (String): Timestamp.
*   `Origin` (String): BGP origin ("IGP", "EGP", "Incomplete").
*   `AS Path` (String): AS path string.
*   `AS Path Count` (Number): Count of ASNs in the path.
*   `Origin AS` (Number): Originating ASN (rightmost in path).
*   `Next Hop` (String): Next hop IP address.
*   `MED` (Number): Multi-Exit Discriminator.
*   `Local Pref` (Number): Local Preference.
*   `Aggregator` (String): Aggregator AS and IP ("{as} {IP}").
*   `Community List` (String): Standard communities.
*   `Ext Community List` (String): Extended communities.
*   `Large Community List` (String): Large communities.
*   `Cluster List` (String): Cluster IDs.
*   `isAtomicAgg` (Boolean): True if atomic aggregate.
*   `isNextHopIPv4` (Boolean): True if next hop is IPv4.
*   `Originator Id` (String): Originator ID.

**Example:**
```json
{
  "Action": "add",
  "Sequence": 1,
  "Hash": "attr_hash_abcdef1234567890",
  "Router Hash": "b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4",
  "Router IP": "10.0.0.1",
  "Peer Hash": "c1d2e3f4a5b6c1d2e3f4a5b6c1d2e3f4",
  "Peer IP": "10.0.0.2",
  "Peer ASN": 65001,
  "Timestamp": "2023-10-27 10:03:00.567890",
  "Origin": "IGP",
  "AS Path": "65001 65002",
  "AS Path Count": 2,
  "Origin AS": 65002,
  "Next Hop": "10.0.0.2",
  "MED": 0,
  "Local Pref": 100,
  "Aggregator": "65001 1.1.1.1",
  "Community List": "65001:100",
  "Ext Community List": "rt:65001:1 rt:65002:1",
  "Large Community List": "65001:100:1 65001:100:2",
  "Cluster List": "1.1.1.1",
  "isAtomicAgg": false,
  "isNextHopIPv4": true,
  "Originator Id": "1.1.1.1"
}
```

---

### Object: <font color="blue">unicast\_prefix</font> (`openbmp.parsed.unicast_prefix`)
IPv4/IPv6 unicast prefixes. Data payload is NDJSON (multiple JSON objects, one per line).

**JSON Keys (for each object in NDJSON stream):**
*   `Action` (String): "add" or "del".
*   `Sequence` (Number): Sequence number for this prefix message.
*   `Hash` (String): MD5 Hash ID for this prefix entry.
*   `Router Hash` (String): Router's hash ID.
*   `Router IP` (String): Router's IP.
*   `Base Attr Hash` (String, Optional): Hash ID of the base attribute set (only for "add", if attributes are present).
*   `Peer Hash` (String): Peer's hash ID.
*   `Peer IP` (String): Peer's IP.
*   `Peer ASN` (Number): Peer's ASN.
*   `Timestamp` (String): Timestamp.
*   `Prefix` (String): IPv4/IPv6 prefix.
*   `Length` (Number): Prefix length.
*   `isIPv4` (Boolean): True if IPv4.
*   `Path ID` (Number): BGP Additional Paths ID (0 if not used).
*   `Labels` (String): Comma-delimited list of MPLS labels.
*   `isPrePolicy` (Boolean): Peer-level flag.
*   `isAdjIn` (Boolean): Peer-level flag (true for Adj-RIB-In).
*   If `Action: "add"` and attributes are present (indicated by `Base Attr Hash`):
    *   `Origin` (String)
    *   `AS Path` (String)
    *   `AS Path Count` (Number)
    *   `Origin AS` (Number)
    *   `Next Hop` (String)
    *   `MED` (Number)
    *   `Local Pref` (Number)
    *   `Aggregator` (String)
    *   `Community List` (String)
    *   `Ext Community List` (String)
    *   `Large Community List` (String)
    *   `Cluster List` (String)
    *   `isAtomicAgg` (Boolean)
    *   `isNextHopIPv4` (Boolean)
    *   `Originator Id` (String)

**Example (one JSON object from NDJSON stream for `Action: "add"`):**
```json
{
  "Action": "add",
  "Sequence": 10,
  "Hash": "prefix_hash_abcdef123",
  "Router Hash": "b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4",
  "Router IP": "10.0.0.1",
  "Base Attr Hash": "attr_hash_abcdef1234567890",
  "Peer Hash": "c1d2e3f4a5b6c1d2e3f4a5b6c1c2d3e4",
  "Peer IP": "10.0.0.2",
  "Peer ASN": 65001,
  "Timestamp": "2023-10-27 10:04:00.678901",
  "Prefix": "192.0.2.0",
  "Length": 24,
  "isIPv4": true,
  "Path ID": 0,
  "Labels": "1001,1002",
  "isPrePolicy": true,
  "isAdjIn": true,
  "Origin": "IGP",
  "AS Path": "65001 65002",
  "AS Path Count": 2,
  "Origin AS": 65002,
  "Next Hop": "10.0.0.2",
  "MED": 0,
  "Local Pref": 100,
  "Aggregator": "",
  "Community List": "65001:100",
  "Ext Community List": "",
  "Large Community List": "",
  "Cluster List": "",
  "isAtomicAgg": false,
  "isNextHopIPv4": true,
  "Originator Id": ""
}
```

---
### Object: <font color="blue">l3vpn</font> (`openbmp.parsed.l3vpn`)
L3VPN prefixes (VPN-IPv4/VPN-IPv6). Data payload is NDJSON.
Structure is similar to `unicast_prefix` but includes L3VPN specific fields.

**JSON Keys (for each object in NDJSON stream):**
*   Includes all keys from `unicast_prefix` (Action, Sequence, Hashes, Peer/Router info, Timestamp, Prefix, Length, isIPv4, Path ID, Labels, isPrePolicy, isAdjIn, and conditional attribute fields).
*   **Additional L3VPN keys:**
    *   `Route Distinguisher` (String): e.g., "65000:123".
    *   `RD Type` (Number): Type of Route Distinguisher.

**Example (one JSON object from NDJSON stream for `Action: "add"`):**
```json
{
  "Action": "add",
  "Sequence": 12,
  "Hash": "l3vpn_hash_abcdef123",
  "Router Hash": "b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4",
  "Router IP": "10.0.0.1",
  "Base Attr Hash": "attr_hash_abcdef1234567890",
  "Peer Hash": "c1d2e3f4a5b6c1d2e3f4a5b6c1c2d3e4",
  "Peer IP": "10.0.0.2",
  "Peer ASN": 65001,
  "Timestamp": "2023-10-27 10:04:30.789012",
  "Prefix": "198.51.100.0",
  "Length": 24,
  "isIPv4": true,
  "Path ID": 0,
  "Labels": "2001",
  "isPrePolicy": true,
  "isAdjIn": true,
  "Route Distinguisher": "65001:100",
  "RD Type": 0,
  "Origin": "IGP",
  "AS Path": "65001 65003",
  "AS Path Count": 2,
  "Origin AS": 65003,
  "Next Hop": "10.0.0.3",
  "MED": 0,
  "Local Pref": 100,
  "Aggregator": "",
  "Community List": "65001:500",
  "Ext Community List": "rt:65001:100",
  "Large Community List": "",
  "Cluster List": "",
  "isAtomicAgg": false,
  "isNextHopIPv4": true,
  "Originator Id": ""
}
```

---

### Object: <font color="blue">evpn</font> (`openbmp.parsed.evpn`)
EVPN NLRIs. Data payload is NDJSON.

**JSON Keys (for each object in NDJSON stream):**
*   Common keys: `Action`, `Sequence`, `Hash` (EVPN NLRI hash), `Router Hash`, `Router IP`, `Base Attr Hash` (optional), `Peer Hash`, `Peer IP`, `Peer ASN`, `Timestamp`.
*   Peer state flags: `isPrePolicy`, `isAdjIn`.
*   Route Distinguisher: `Route Distinguisher`, `RD Type`.
*   EVPN specific keys:
    *   `Originating Router IP Len` (Number): Length of Originating Router's IP.
    *   `Originating Router IP` (String): Originating Router's IP Address.
    *   `Ethernet Segment Identifier` (String): ESI.
    *   `Ethernet Tag ID Hex` (String): Ethernet Tag ID in hex.
    *   `MAC Len` (Number): Length of MAC Address.
    *   `MAC` (String): MAC Address.
    *   `IP Len` (Number): Length of IP Address (associated with MAC).
    *   `IP` (String): IP Address (associated with MAC, can be empty).
    *   `MPLS Label 1` (Number): First MPLS Label.
    *   `MPLS Label 2` (Number): Second MPLS Label (0 if not present).
    *   `Path ID` (Number): BGP Additional Paths ID. (Note: Unlike unicast/l3vpn, Prefix/Length/isIPv4 from `obj_rib` are generally not primary fields for EVPN messages in OpenBMP's output and are omitted to match TSV).
*   Conditional attribute fields (if `Action: "add"`): `Origin`, `AS Path`, ..., `Large Community List`.

**Example (one JSON object from NDJSON stream for `Action: "add"`):**
```json
{
  "Action": "add",
  "Sequence": 15,
  "Hash": "evpn_hash_abcdef123",
  "Router Hash": "b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4",
  "Router IP": "10.0.0.1",
  "Base Attr Hash": "attr_hash_abcdef1234567890",
  "Peer Hash": "c1d2e3f4a5b6c1d2e3f4a5b6c1c2d3e4",
  "Peer IP": "10.0.0.2",
  "Peer ASN": 65001,
  "Timestamp": "2023-10-27 10:05:00.890123",
  "isPrePolicy": true,
  "isAdjIn": true,
  "Route Distinguisher": "65001:200",
  "RD Type": 0,
  "Originating Router IP Len": 4,
  "Originating Router IP": "3.3.3.3",
  "Ethernet Segment Identifier": "type0:aabbccddeeff00112233",
  "Ethernet Tag ID Hex": "00000000",
  "MAC Len": 6,
  "MAC": "00:11:22:33:44:55",
  "IP Len": 0,
  "IP": "",
  "MPLS Label 1": 1001,
  "MPLS Label 2": 0,
  "Path ID": 0,
  "Origin": "IGP",
  "AS Path": "65001 65004",
  "AS Path Count": 2,
  "Origin AS": 65004,
  "Next Hop": "10.0.0.4",
  "MED": 0,
  "Local Pref": 100,
  "Community List": "65001:600",
  "Large Community List": ""
}
```

---

### Object: <font color="blue">ls\_node</font> (`openbmp.parsed.ls_node`)
BGP Link-State Nodes. Data payload is NDJSON.

**JSON Keys (for each object in NDJSON stream):**
*   Common keys: `Action`, `Sequence`, `Hash` (LS Node hash), `Base Attr Hash`, `Router Hash`, `Router IP`, `Peer Hash`, `Peer IP`, `Peer ASN`, `Timestamp`.
*   Peer state flags: `isPrePolicy`, `isAdjIn`.
*   Link-State Node specific keys:
    *   `IGP Router Id` (String): Printed form (e.g., "1.1.1.1" or "1122.3344.5566.7788").
    *   `Router Id` (String): Printed form of the node's BGP Router ID (IP address).
    *   `Routing Id` (Number): Routing universe identifier (`node.id`).
    *   `LS Id` (Number): Link-State ID (integer, was hex in TSV).
    *   `Mt Id` (String): Multi-Topology IDs (e.g., "[0x0],[0x1]").
    *   `Ospf Area Id` (String): OSPF Area ID (e.g., "0.0.0.0").
    *   `Isis Area Id` (String): ISIS Area ID (e.g., "49.0001").
    *   `Protocol` (String): IGP Protocol (e.g., "OSPFv2", "IS-IS_L2").
    *   `Flags` (String): Node flags (e.g., "O" for OSPF Overload).
    *   `Node Name` (String): ISIS hostname or resolved name.
    *   `SR-Capabilities TLV` (String): Segment Routing capabilities.
*   Attribute fields: `AS Path`, `Local Pref`, `MED`, `Next Hop`.

**Example (one JSON object from NDJSON stream):**
```json
{
  "Action": "add",
  "Sequence": 20,
  "Hash": "lsnode_hash_abcdef",
  "Base Attr Hash": "attr_hash_12345",
  "Router Hash": "b1c2...",
  "Router IP": "10.0.0.1",
  "Peer Hash": "c1d2...",
  "Peer IP": "10.0.0.2",
  "Peer ASN": 65001,
  "Timestamp": "2023-10-27 10:06:00.123123",
  "isPrePolicy": true,
  "isAdjIn": true,
  "IGP Router Id": "1.1.1.1",
  "Router Id": "192.168.10.1",
  "Routing Id": 0,
  "LS Id": 268435457,
  "Mt Id": "[0x0]",
  "Ospf Area Id": "0.0.0.0",
  "Isis Area Id": "",
  "Protocol": "OSPFv2",
  "Flags": "O",
  "Node Name": "my-ospf-router",
  "SR-Capabilities TLV": "",
  "AS Path": "65001",
  "Local Pref": 100,
  "MED": 0,
  "Next Hop": "10.0.0.2"
}
```

---

### Object: <font color="blue">ls\_link</font> (`openbmp.parsed.ls_link`)
BGP Link-State Links. Data payload is NDJSON. This object has many fields.

**JSON Keys (selected, full list in implementation):**
*   Common keys: `Action`, `Sequence`, `Hash` (LS Link hash), `Base Attr Hash`, `Router Hash`, `Router IP`, `Peer Hash`, `Peer IP`, `Peer ASN`, `Timestamp`.
*   Peer state flags: `isPrePolicy`, `isAdjIn`.
*   Link-State Link specific keys:
    *   `IGP Router Id` (String): Local IGP Router ID.
    *   `Router Id` (String): Local Router ID.
    *   `Routing Id` (Number).
    *   `LS Id` (Number).
    *   `Ospf Area Id` (String).
    *   `Isis Area Id` (String).
    *   `Protocol` (String).
    *   `Mt Id` (Number): Multi-Topology ID.
    *   `Local Link Id` (Number).
    *   `Remote Link Id` (Number).
    *   `Interface IP` (String).
    *   `Neighbor IP` (String).
    *   `IGP Metric` (Number).
    *   `Admin Group` (Number).
    *   `Max Link BW` (Number).
    *   `Max Resv BW` (Number).
    *   `Unreserved BW` (String): Comma-delimited unreserved bandwidths.
    *   `TE Default Metric` (Number).
    *   `Link Protection` (String).
    *   `MPLS Proto Mask` (String).
    *   `SRLG` (String): Comma-delimited SRLG hex values.
    *   `Link Name` (String).
    *   `Remote Node Hash` (String).
    *   `Local Node Hash` (String).
    *   `Remote IGP Router Id` (String).
    *   `Remote Router Id` (String).
    *   `Local Node ASN` (Number).
    *   `Remote Node ASN` (Number).
    *   `EPE Peer Node SID` (String).
    *   `Adjacency Segment Identifier` (String).
*   Attribute fields: `AS Path`, `Local Pref`, `MED`, `Next Hop`.

**Example (one JSON object, abridged):**
```json
{
  "Action": "add",
  "Sequence": 25,
  "Hash": "lslink_hash_abcdef",
  "Base Attr Hash": "attr_hash_12345",
  "Timestamp": "2023-10-27 10:07:00.234234",
  "IGP Router Id": "1.1.1.1",
  "Router Id": "192.168.10.1",
  "Protocol": "OSPFv2",
  "Interface IP": "10.1.1.1",
  "Neighbor IP": "10.1.1.2",
  "IGP Metric": 10,
  "Link Name": "to_router2_ospf",
  "Remote Node Hash": "lsnode_hash_fedcba",
  "Local Node Hash": "lsnode_hash_abcdef"
  // ... other fields ...
}
```

---

### Object: <font color="blue">ls\_prefix</font> (`openbmp.parsed.ls_prefix`)
BGP Link-State Prefixes. Data payload is NDJSON.

**JSON Keys (selected, full list in implementation):**
*   Common keys: `Action`, `Sequence`, `Hash` (LS Prefix hash), `Base Attr Hash`, `Router Hash`, `Router IP`, `Peer Hash`, `Peer IP`, `Peer ASN`, `Timestamp`.
*   Peer state flags: `isPrePolicy`, `isAdjIn`.
*   Link-State Prefix specific keys:
    *   `IGP Router Id` (String).
    *   `Router Id` (String).
    *   `Routing Id` (Number).
    *   `LS Id` (Number).
    *   `Ospf Area Id` (String).
    *   `Isis Area Id` (String).
    *   `Protocol` (String).
    *   `Local Node Hash` (String).
    *   `Mt Id` (Number).
    *   `Ospf Route Type` (String).
    *   `IGP Flags` (String).
    *   `Route Tag` (Number).
    *   `External Route Tag` (Number).
    *   `Ospf Forwarding Addr` (String).
    *   `IGP Metric` (Number).
    *   `Prefix` (String).
    *   `Prefix Length` (Number).
    *   `Prefix-SID TLV` (String).
*   Attribute fields: `AS Path`, `Local Pref`, `MED`, `Next Hop`.

**Example (one JSON object, abridged):**
```json
{
  "Action": "add",
  "Sequence": 30,
  "Hash": "lsprefix_hash_abcdef",
  "Base Attr Hash": "attr_hash_12345",
  "Timestamp": "2023-10-27 10:08:00.345345",
  "IGP Router Id": "1.1.1.1",
  "Protocol": "OSPFv2",
  "Local Node Hash": "lsnode_hash_abcdef",
  "Prefix": "172.16.0.0",
  "Prefix Length": 16,
  "IGP Metric": 100
  // ... other fields ...
}
```

---

Message API: BMP RAW Data
------------------------------------
(This section remains unchanged as BMP RAW data format is not affected)

### Headers
Header | Value | Description
--------|-------|-------------
**V**| 1.1 | Schema version, currently 1.1
**C\_HASH\_ID** | hash string | Collector Hash Id
**R\_HASH\_ID** | hash string | Router Hash Id
**L** | length | Length of the data in bytes


### Data
Data is the binary BMP message data. This includes the BMP headers and the BGP data (if present in the BMP message).

Binary data begins immediately after the headers and the double newline ("**\\n\\n**")

The binary data can be replayed and consumed by any BMP receiver. Data is unaltered and is an identical copy from what was received by the router. This means the BMP version is relative to the router implementation. Monitor **openbmp.parsed.router** to get router details, including the **r\_hash\_id**.
