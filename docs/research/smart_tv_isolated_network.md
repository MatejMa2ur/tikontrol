# Smart TV on an isolated IoT network (2026-12)

How to use a smart TV (Google TV with AirPlay and HomeKit) on an IoT network that can't reach the main network, and
what tikontrol still lacks for it. Each point says whether it was tested or only read.

## Goal

- Main network → IoT network: allowed, so phones can control the TV.
- IoT network → main network: blocked. The TV only gets the internet.
- Phones on the main network still find the TV.

## Finding the TV: two parts are needed

mDNS doesn't cross networks by itself. RouterOS can repeat it, but an isolated network needs a firewall rule as well:

1. `/ip/dns mdns-repeat-ifaces` with both interfaces (the setting needs RouterOS 7.16 or later).
2. An input rule that accepts UDP 5353 to 224.0.0.251 from the IoT interface, above the rule that drops input from
   networks outside the LAN list. Without it the router never hears the TV's answers.

Example with made-up interface names. Input firewall changes are high risk, so review the rule order first:

```routeros
/ip/dns/set mdns-repeat-ifaces=bridge-main,bridge-iot
/ip/firewall/filter/add chain=input action=accept protocol=udp dst-address=224.0.0.251 dst-port=5353 \
  in-interface=bridge-iot comment="IoT discovery (mDNS)" place-before=[find comment="drop input not from LAN"]
```

Undo: set `mdns-repeat-ifaces` back to its earlier value (empty if it was off) and remove the rule by its comment.

**Tested** on a real router: with both parts, a computer on the main network found the TV as AirPlay, HomeKit and Android
TV remote, and could open its control ports. The rules that isolate the IoT network stayed on.

**Side effect:** IoT devices also see the names of main-network devices that announce themselves. They still can't
connect to them.

## Gap in tikontrol

`set-mdns-repeat` only writes `mdns-repeat-ifaces`; it adds no firewall rule and gives no warning. When the router's
firewall drops input from the IoT network, the switch looks on but discovery doesn't work. The IoT network preset uses
the same intent. To fix:

- Detect when input from a chosen interface is dropped before UDP 5353 is accepted.
- Add the accept rule in the same Safe apply, tagged, in the right place, with the input firewall warning.
- Remove only our own rule when the repeater is turned off, and test the rollback on CHR.

## Pairing and AirPlay

- **Pairing (read):** others [pair on the IoT network](https://baihuqian.github.io/2019-09-10-secure-home-network-using-homekit-devices-across-vlans)
  and then move the phone back. Apple says the
  [iPhone, accessories and home hub should be on the same Wi-Fi](https://support.apple.com/en-sg/126198), so use across
  networks isn't an officially described setup.
- **RouterOS (read):** results are mixed: [one user got the repeater working](https://forum.mikrotik.com/t/help-to-setup-mdns-through-vlans/270310),
  [another found the device but couldn't cast](https://forum.mikrotik.com/t/mdns-vlan-setup-help/180513).
- **AirPlay video (read):** the TV may have to [connect back to the phone](https://forum.netgate.com/post/1124112), which
  isolation blocks. Opening those ports weakens the isolation, so it should stay a separate, explicit choice.
- **Not tested:** pairing in the Home app, control and AirPlay video across the two networks.

## Less tracking on the TV (read)

- Isolation protects the home network. It doesn't stop the TV or its apps from sending data to the internet.
- [Apps only mode](https://support.google.com/googletv/answer/10267283?hl=en) turns off personalised suggestions; some
  sponsored content stays.
- [Delete the advertising ID](https://support.google.com/googletv/answer/13392198?hl=en-au) and decline the TV maker's
  [viewing-data terms](https://www.consumerreports.org/privacy/how-to-turn-off-smart-tv-snooping-features).
- Most private: keep the TV offline and use a computer or streaming box over HDMI.
