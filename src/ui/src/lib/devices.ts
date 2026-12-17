// A catalogue of MikroTik hardware, for our own schematic drawing of each model's port side (DeviceFace.svelte).
// Port groups, PoE, USB, console and power inputs come from MikroTik's public spec tables where a product page
// exists; the rest is from memory and carries `unsure`. Case colour and the left-to-right panel order are never in
// the spec tables, so they are our best reading for every row. docs/research/devices.md lists all rows.
// Pure on purpose: tests/devices.test.ts runs it under plain node.

export type PortKind = 'ether' | 'sfp' | 'sfp+' | 'sfp28' | 'qsfp+' | 'qsfp28' | 'combo'
export type Form = 'desk' | 'rack' | 'rack10' | 'wall' | 'ceiling' | 'outdoor' | 'board' | 'card'
export type Body = 'white' | 'black' | 'silver' | 'red'
/** in = powered by this port, out = powers a device, io = either (RB5009 PoE, hAP ax² ether1) */
export type Poe = 'in' | 'out' | 'io'
/**
 * One run of evenly spaced ports of one kind and speed. rows: 2 = stacked, numbered top, bottom, top, …
 * (CRS326-24G: 1 above 2). poe applies to every port, poeAt to single ports (1-based within the group).
 */
export type PortGroup = { kind: PortKind; count: number; speed: string; poe?: Poe; poeAt?: Record<number, Poe>; rows: 1 | 2; start: number }
export type Power = 'dc' | 'dc2' | 'psu' | '2psu' | 'terminal' | 'usbc' | 'usbm'
export type DeviceModel = {
  codes: string[] // board codes as RouterOS reports them in /system/routerboard `model`
  match: RegExp
  name: string
  form: Form
  body: Body
  groups: PortGroup[]
  usb: ('A' | 'C' | 'micro')[] // data USB; power-only USB is in `power`
  sd: boolean
  m2: boolean
  console: boolean // serial console
  consoleKind?: 'rj45' | 'db9' // DB9 = RS232 (CRS309); RJ45 otherwise
  lcd: boolean
  sim: boolean
  power: Power[]
  wifi: string[] // GHz bands: '2.4' | '5' | '6' | '60'
  swos: boolean // runs SwOS only, so tikontrol can't connect to it; drawn for completeness
  unsure?: string // what isn't confirmed by a spec table; check against a real device
}

// Port groups: "<count><kind>[speed][:in|:out|:io[@n,m]][/2][#start]", in panel order, left to right.
// ":in" = every port of the group, ":in@1:out@5" = only port 1 takes PoE and port 5 gives it.
// kinds: e = copper RJ45 (speed 100M, 1G, 2.5G, 10G), sfp, s+ (SFP+), s28 (SFP28), q+ (QSFP+), q28 (QSFP28),
// combo (RJ45/SFP; add 10G for SFP+). #n = first default-name number when it doesn't start at 1 (CRS112: sfp9).
// Extras: dc, dc2 (two DC jacks), psu (one PSU), 2psu (two PSU slots), terminal (2-pin DC), usbc / usbm (power
// over USB-C / micro-USB), usbA, usbC, usbM (data USB), sd (microSD), m2, con (serial, RJ45), db9 (serial, RS232 DB9),
// lcd, sim, swos. Case colours checked against mikrotik.com product photos (Dec 2026): L009 (both), RB2011 desk
// models, RB3011, RB4011, RB5009, hAP ax³, CCR2004-16G-2S+, CRS309.
type Row = [codes: string, name: string, form: Form, body: Body, ports: string, extras: string, wifi: string, unsure?: string]

// prettier-ignore
const ROWS: Row[] = [
  // home routers and access points: hAP, hEX, Chateau, Audience, mAP
  ['RB941-2nD', 'hAP lite', 'desk', 'white', '4e100M', 'usbm', '2.4'],
  ['RB931-2nD', 'hAP mini', 'desk', 'white', '3e100M', 'usbm', '2.4'],
  ['RB951Ui-2nD', 'hAP', 'desk', 'white', '5e100M:in@1:out@5', 'dc usbA', '2.4'],
  ['RB951Ui-2HnD', 'RB951Ui-2HnD', 'desk', 'white', '5e100M:in@1:out@5', 'dc usbA', '2.4'],
  ['RB951G-2HnD', 'RB951G-2HnD', 'desk', 'white', '5e1G:in@1', 'dc usbA', '2.4'],
  ['RB952Ui-5ac2nD', 'hAP ac lite', 'desk', 'white', '5e100M:in@1:out@5', 'dc usbA', '2.4 5'],
  ['RB962UiGS-5HacT2HnT', 'hAP ac', 'desk', 'white', '5e1G:in@1:out@5 1sfp', 'dc usbA', '2.4 5'],
  ['RBD52G-5HacD2HnD', 'hAP ac²', 'desk', 'white', '5e1G:in@1', 'dc usbA', '2.4 5'],
  ['RBD53iG-5HacD2HnD', 'hAP ac³', 'desk', 'white', '5e1G:in@1:out@5', 'dc usbA', '2.4 5'],
  ['C52iG-5HaxD2HaxD', 'hAP ax²', 'desk', 'white', '5e1G:io@1', 'dc', '2.4 5'],
  ['C53UiG+5HPaxD2HPaxD', 'hAP ax³', 'desk', 'black', '1e2.5G:io 4e1G', 'dc usbA', '2.4 5'],
  ['L41G-2axD', 'hAP ax lite', 'desk', 'white', '4e1G', 'usbc', '2.4'],
  ['E62iUGS-2axD5axT', 'hAP ax S', 'desk', 'white', '5e1G:in@1:out@5 1sfp2.5G', 'dc usbA', '2.4 5'],
  ['A42G-HbeP', 'hAP be lite', 'desk', 'white', '1e2.5G 3e1G', 'usbc', '2.4 5', 'which port is 2.5G'],
  ['MA53UG+HbeH', 'hAP be³ Media', 'desk', 'white', '5e2.5G:in@1', 'dc usbC usbA usbA sd', '2.4 5 6', 'USB-C and microSD (spec table: 3 × USB)'],
  ['RBmAP2nD', 'mAP', 'desk', 'white', '2e100M:in@1:out@2', 'dc usbm usbM', '2.4'],
  ['RBmAPL-2nD', 'mAP lite', 'desk', 'white', '1e100M:in', 'usbm', '2.4'],
  ['RB750r2', 'hEX lite', 'desk', 'white', '5e100M:in@1', 'dc', ''],
  ['RB750Gr2', 'hEX (r2)', 'desk', 'white', '5e1G:in@1', 'dc', '', 'no spec table: PoE, USB'],
  ['RB750Gr3', 'hEX', 'desk', 'white', '5e1G:in@1', 'dc usbA sd', ''],
  ['E50UG', 'hEX refresh', 'desk', 'white', '5e1G:in@1', 'dc usbA', ''],
  ['RB760iGS', 'hEX S', 'desk', 'white', '5e1G:in@1:out@5 1sfp', 'dc usbA sd', ''],
  ['E60iUGS', 'hEX S (2025)', 'desk', 'white', '5e1G:in@1:out@5 1sfp2.5G', 'dc usbA', ''],
  ['RB750UPr2', 'hEX PoE lite', 'desk', 'white', '1e100M:in 4e100M:out', 'dc usbA', ''],
  ['RB960PGS', 'hEX PoE', 'desk', 'white', '1e1G:in 4e1G:out 1sfp', 'dc usbA', ''],
  ['RB750P-PBr2', 'PowerBox', 'outdoor', 'white', '1e100M:in 4e100M:out', 'dc', ''],
  ['RB960PGS-PB', 'PowerBox Pro', 'outdoor', 'white', '1e1G:in 4e1G:out 1sfp', 'dc', ''],
  ['D53G-5HacD2HnD|RBD53G-5HacD2HnD', 'Chateau (LTE6 / LTE7 / LTE12 / 5G)', 'desk', 'white', '5e1G', 'dc usbA sim', '2.4 5', 'one board code for several modem kits'],
  ['RBD53GR-5HacD2HnD', 'Chateau LTE6 / hAP ac³ LTE6 kit', 'desk', 'white', '5e1G', 'dc usbA sim', '2.4 5', 'no spec table: PoE'],
  ['S53UG+5HaxD2HaxD', 'Chateau ax (LTE7 / LTE18 / 5G)', 'desk', 'white', '1e2.5G 4e1G', 'dc usbA sim', '2.4 5', 'which port is 2.5G'],
  ['H53UiG-5HaxQ2HaxQ', 'Chateau PRO ax', 'desk', 'white', '5e1G:out@5', 'dc usbA', '2.4 5'],
  ['RBD25G-5HPacQD2HPnD', 'Audience', 'desk', 'white', '2e1G:in@1', 'dc', '2.4 5', 'no spec table: PoE, USB'],
  ['RBD25GR-5HPacQD2HPnD', 'Audience LTE6 kit', 'desk', 'white', '2e1G:in@1', 'dc sim', '2.4 5', 'no spec table: PoE, USB'],

  // routers
  ['RB2011UiAS-2HnD', 'RB2011UiAS (Wi-Fi)', 'desk', 'red', '5e1G:in@1 5e100M:out@5 1sfp', 'dc usbA con lcd', '2.4', 'LCD'],
  ['RB2011UiAS', 'RB2011UiAS', 'desk', 'red', '5e1G:in@1 5e100M:out@5 1sfp', 'dc usbA con lcd', '', 'LCD; the -RM kit is a black 1U rack case with the same board code'],
  ['RB2011iLS', 'RB2011iLS', 'desk', 'red', '5e1G:in@1 5e100M:out@5 1sfp', 'dc', ''],
  ['RB2011iL', 'RB2011iL', 'desk', 'red', '5e1G:in@1 5e100M:out@5', 'dc', ''],
  ['RB3011UiAS', 'RB3011', 'rack', 'black', '10e1G:in@1:out@10 1sfp', 'dc usbA con lcd', '', 'LCD'],
  ['RB4011iGS+', 'RB4011', 'rack', 'black', '10e1G:in@1:out@10 1s+', 'dc con', ''],
  ['RB4011iGS+5HacQ2HnD', 'RB4011 Wi-Fi', 'desk', 'black', '10e1G:in@1:out@10 1s+', 'dc con', '2.4 5'],
  ['RB5009UG+S+', 'RB5009', 'desk', 'black', '1e2.5G:in 7e1G 1s+', 'dc terminal usbA', ''],
  ['RB5009UPr+S+', 'RB5009 PoE', 'desk', 'black', '1e2.5G:io 7e1G:io 1s+', 'dc terminal usbA', ''],
  ['RB5009UPr+S+OUT', 'RB5009 PoE outdoor', 'outdoor', 'white', '1e2.5G:io 7e1G:io 1s+', 'terminal usbA', ''],
  ['RB6011UiG+S+', 'RB6011', 'rack', 'silver', '1e1G:in 4e2.5G 5e1G:out@5 1s+', 'dc usbA con m2', '', 'which four ports are 2.5G'],
  ['L009UiGS', 'L009', 'rack', 'red', '8e1G:in@1:out@8 1sfp2.5G', 'dc usbA con', ''],
  ['L009UiGS-2HaxD', 'L009 Wi-Fi', 'desk', 'red', '8e1G:in@1:out@8 1sfp2.5G', 'dc usbA con', '2.4'],
  ['RB1100x4', 'RB1100AHx4', 'rack', 'silver', '13e1G:in@1', 'psu terminal sd con', '', 'AC supply, row layout'],
  ['RB1100Dx4', 'RB1100AHx4 Dude Edition', 'rack', 'silver', '13e1G:in@1', 'psu terminal sd con m2', '', 'AC supply, row layout'],
  ['RB1100AHx2', 'RB1100AHx2', 'rack', 'silver', '13e1G:in@1', 'psu terminal sd con', '', 'AC supply, row layout'],
  ['RB450Gx4', 'RB450Gx4', 'board', 'silver', '5e1G:in@1:out@5', 'dc sd con', ''],
  ['RBM33G', 'RBM33G', 'board', 'silver', '3e1G', 'dc usbA m2 sim con', ''],
  ['RBM11G', 'RBM11G', 'board', 'silver', '1e1G:in', 'dc', '', 'no spec table'],
  ['RDS2216-2XG-4S+4XS-2XQ', 'ROSE Data Server', 'rack', 'silver', '1e1G 2e10G 4s+ 4s28 2q28', '2psu usbA usbA con m2', '', 'panel order, power'],

  // Cloud Core Routers
  ['CCR1009-7G-1C-1S+', 'CCR1009-7G-1C-1S+', 'rack', 'silver', '7e1G:in@1 1combo 1s+', '2psu usbM sd con', ''],
  ['CCR1009-7G-1C-PC', 'CCR1009-7G-1C-PC', 'desk', 'silver', '7e1G:in@1 1combo', 'dc usbM con', ''],
  ['CCR1016-12G', 'CCR1016-12G', 'rack', 'silver', '12e1G/2', 'psu usbA con lcd', '', 'LCD, row layout, power'],
  ['CCR1016-12S-1S+', 'CCR1016-12S-1S+', 'rack', 'silver', '12sfp/2 1s+', 'psu usbA sd con lcd', '', 'LCD, row layout, power'],
  ['CCR1036-12G-4S', 'CCR1036-12G-4S', 'rack', 'silver', '12e1G/2 4sfp', 'psu usbA con lcd', '', 'no spec table: all of it'],
  ['CCR1036-8G-2S+', 'CCR1036-8G-2S+', 'rack', 'silver', '8e1G/2 2s+', '2psu usbA sd m2 con lcd', '', 'LCD, power'],
  ['CCR1072-1G-8S+', 'CCR1072-1G-8S+', 'rack', 'silver', '1e1G 8s+', '2psu usbA usbM sd m2 con lcd', '', 'LCD'],
  ['CCR2004-16G-2S+', 'CCR2004-16G-2S+', 'rack', 'white', '16e1G/2 2s+', '2psu usbA con', ''],
  ['CCR2004-16G-2S+PC', 'CCR2004-16G-2S+PC', 'desk', 'silver', '16e1G/2 2s+', 'dc terminal usbA con', ''],
  ['CCR2004-1G-12S+2XS', 'CCR2004-1G-12S+2XS', 'rack', 'silver', '1e1G 12s+/2 2s28', '2psu con', '', 'power, SFP+ rows'],
  ['CCR2004-1G-2XS-PCIe', 'CCR2004 PCIe card', 'card', 'silver', '1e1G 2s28', '', ''],
  ['CCR2116-12G-4S+', 'CCR2116-12G-4S+', 'rack', 'silver', '13e1G/2 4s+', '2psu con m2', '', 'which ether is the management port'],
  ['CCR2216-1G-12XS-2XQ', 'CCR2216-1G-12XS-2XQ', 'rack', 'silver', '1e1G 12s28/2 2q28', '2psu con m2', '', 'SFP28 rows'],

  // Cloud Router Switches
  ['CRS106-1C-5S', 'CRS106-1C-5S', 'desk', 'white', '1combo 5sfp', 'dc con', '', 'PoE in port'],
  ['CRS109-8G-1S-2HnD', 'CRS109-8G-1S-2HnD', 'desk', 'white', '8e1G:in@1 1sfp', 'dc usbM con', '2.4'],
  ['CRS112-8G-4S', 'CRS112-8G-4S', 'desk', 'white', '8e1G:in@1 4sfp#9', 'dc con', '', 'SFP names (sfp9-sfp12)'],
  ['CRS112-8P-4S', 'CRS112-8P-4S', 'desk', 'white', '8e1G:out 4sfp#9', 'dc2 con', '', 'SFP names (sfp9-sfp12)'],
  ['CRS125-24G-1S', 'CRS125-24G-1S', 'rack', 'silver', '24e1G/2 1sfp', 'psu con lcd', '', 'no spec table: all of it'],
  ['CRS125-24G-1S-2HnD', 'CRS125-24G-1S-2HnD', 'desk', 'white', '24e1G:in@1/2 1sfp', 'dc usbM con lcd', '2.4', 'LCD, row layout'],
  ['CRS210-8G-2S+', 'CRS210-8G-2S+', 'desk', 'white', '8e1G:in@1 2s+', 'dc con', ''],
  ['CRS212-1G-10S-1S+', 'CRS212-1G-10S-1S+', 'desk', 'white', '1e1G 10sfp/2 1s+', 'dc con', '', 'SFP rows'],
  ['CRS226-24G-2S+', 'CRS226-24G-2S+', 'rack', 'silver', '24e1G:in@1/2 2s+', 'dc con', ''],
  ['CRS304-4XG', 'CRS304-4XG', 'desk', 'silver', '4e10G 1e1G:in', 'dc terminal', '', 'which port takes PoE in'],
  ['CRS305-1G-4S+', 'CRS305-1G-4S+', 'desk', 'silver', '1e1G:in 4s+', 'dc2', '', 'ether1 sits on the back'],
  ['CRS305-1G-4S+OUT', 'FiberBox Plus', 'outdoor', 'white', '1e1G:in 4s+', 'dc terminal con', ''],
  ['CRS306-6S', 'CRS306-6S', 'desk', 'silver', '1e1G:in 6sfp2.5G', 'dc con', ''],
  ['CRS309-1G-8S+', 'CRS309-1G-8S+', 'desk', 'white', '1e1G:in 8s+', 'dc db9', ''],
  ['CRS310-1G-5S-4S+', 'CRS310-1G-5S-4S+', 'desk', 'silver', '1e1G:in 5sfp 4s+', 'dc con', ''],
  ['CRS310-1G-5S-4S+OUT', 'netFiber 9', 'outdoor', 'white', '1e1G:in 5sfp 4s+', 'dc con', ''],
  ['CRS310-8G+2S+', 'CRS310-8G+2S+', 'desk', 'silver', '8e2.5G 2s+', 'dc usbA', ''],
  ['CRS312-4C+8XG', 'CRS312-4C+8XG', 'rack', 'silver', '8e10G/2 4combo10G 1e100M', '2psu usbA con', '', 'panel order, power'],
  ['CRS317-1G-16S+', 'CRS317-1G-16S+', 'rack', 'silver', '1e1G 16s+/2', '2psu con', ''],
  ['CRS318-1Fi-15Fr-2S', 'netPower 15FR', 'outdoor', 'white', '16e100M:in 2sfp', 'dc', '', 'which port is PoE-out (spec: ether15)'],
  ['CRS318-16P-2S+', 'netPower 16P', 'outdoor', 'white', '16e1G:out 2s+', 'dc2', ''],
  ['CRS320-8P-8B-4S+', 'CRS320-8P-8B-4S+', 'rack', 'silver', '16e1G:out/2 4s+ 1e1G', '2psu con', '', 'management port position'],
  ['CRS326-24G-2S+', 'CRS326-24G-2S+', 'rack', 'silver', '24e1G:in@1/2 2s+', 'dc con', ''],
  ['CRS326-24S+2Q+', 'CRS326-24S+2Q+', 'rack', 'silver', '1e100M 24s+/2 2q+', '2psu usbA con', ''],
  ['CRS326-4C+20G+2Q+', 'CRS326-4C+20G+2Q+', 'rack', 'silver', '1e100M 20e2.5G/2 4combo10G 2q+', '2psu con', '', 'panel order'],
  ['CRS328-24P-4S+', 'CRS328-24P-4S+', 'rack', 'silver', '24e1G:out/2 4s+', 'psu con', '', 'LCD'],
  ['CRS328-4C-20S-4S+', 'CRS328-4C-20S-4S+', 'rack', 'silver', '4combo 20sfp/2 4s+', '2psu con', ''],
  ['CRS354-48G-4S+2Q+', 'CRS354-48G-4S+2Q+', 'rack', 'silver', '48e1G/2 4s+ 2q+ 1e100M', '2psu con', '', 'management port name (ether49)'],
  ['CRS354-48P-4S+2Q+', 'CRS354-48P-4S+2Q+', 'rack', 'silver', '48e1G:out/2 4s+ 2q+ 1e100M', 'psu con', '', 'management port name (ether49)'],
  ['CRS418-8P-8G-2S+', 'CRS418-8P-8G-2S+', 'rack', 'silver', '8e1G 8e1G:out 2s+ 1e1G', '2psu usbA con', '', 'panel order, management port'],
  ['CRS418-8P-8G-2S+5axQ2axQ', 'CRS418 Wi-Fi', 'rack', 'silver', '8e1G 8e1G:out 2s+ 1e1G', '2psu usbA con', '2.4 5', 'panel order, management port'],
  ['CRS504-4XQ', 'CRS504-4XQ', 'desk', 'silver', '4q28 1e100M:in', 'dc terminal 2psu con', '', 'which port takes PoE in'],
  ['CRS504-4XQ-OUT', 'CRS504-4XQ-OUT', 'outdoor', 'white', '4q28 1e100M:in', 'dc terminal con', '', 'which port takes PoE in'],
  ['CRS510-8XS-2XQ', 'CRS510-8XS-2XQ', 'desk', 'silver', '8s28 2q28 1e100M:in', 'dc terminal 2psu con', '', 'which port takes PoE in'],
  ['CRS518-16XS-2XQ', 'CRS518-16XS-2XQ', 'rack', 'silver', '16s28/2 2q28 1e100M', '2psu usbA con', ''],
  ['CRS520-4XS-16XQ', 'CRS520-4XS-16XQ', 'rack', 'silver', '2e10G 4s28 16q28/2', '2psu con', '', 'panel order'],

  // SwOS switches (no RouterOS API; drawn for completeness)
  ['CSS106-5G-1S', 'RB260GS (CSS106-5G-1S)', 'desk', 'white', '5e1G:in@1 1sfp', 'dc swos', ''],
  ['CSS106-1G-4P-1S', 'RB260GSP (CSS106-1G-4P-1S)', 'desk', 'white', '1e1G:in 4e1G:out 1sfp', 'dc swos', ''],
  ['CSS318-16G-2S+', 'CSS318-16G-2S+', 'desk', 'silver', '16e1G/2 2s+', 'dc swos', '', 'power, row layout'],
  ['CSS326-24G-2S+', 'CSS326-24G-2S+', 'rack', 'silver', '24e1G:in@1/2 2s+', 'dc swos', ''],
  ['CSS610-8G-2S+', 'CSS610-8G-2S+', 'desk', 'silver', '8e1G:in@1 2s+', 'dc swos', ''],
  ['CSS610-8P-2S+', 'CSS610-8P-2S+', 'desk', 'silver', '8e1G:out 2s+', 'dc psu swos', ''],
  ['CSS610-8P-2S+OUT', 'netPower Lite 8P', 'outdoor', 'white', '8e1G:out 2s+', 'terminal swos', ''],
  ['CSS610-1Gi-7R-2S+OUT', 'netPower Lite 7R', 'outdoor', 'white', '7e1G:in 1e1G:out 2s+', 'dc terminal swos', ''],
  ['CSS606-1G-2Gi-3S+OUT', 'GPeR x6', 'outdoor', 'white', '1e1G:in 2e1G:out 3s+', 'dc swos', ''],

  // indoor access points
  ['RBcAPL-2nD', 'cAP lite', 'ceiling', 'white', '1e100M:in', 'usbm', '2.4'],
  ['RBcAP2nD', 'cAP', 'ceiling', 'white', '1e100M:in', '', '2.4'],
  ['RBcAPGi-5acD2nD', 'cAP ac', 'ceiling', 'white', '2e1G:in@1:out@2', '', '2.4 5'],
  ['RBcAPGi-5acD2nD-XL', 'cAP XL ac', 'ceiling', 'white', '2e1G:in@1:out@2', '', '2.4 5'],
  ['cAPGi-5HaxD2HaxD', 'cAP ax', 'ceiling', 'white', '2e1G:in@1:out@2', 'dc', '2.4 5'],
  ['RBwAP2nD', 'wAP', 'wall', 'white', '1e100M:in', 'dc', '2.4'],
  ['RBwAPG-5HacT2HnD', 'wAP ac', 'wall', 'white', '1e1G:in', '', '2.4 5'],
  ['RBwAPG-5HacD2HnD', 'wAP ac (2019)', 'wall', 'white', '1e1G:in', 'dc', '2.4 5', 'no spec table: all of it'],
  ['wAPG-5HaxD2HaxD', 'wAP ax', 'wall', 'white', '2e1G:in@1', 'dc', '2.4 5'],
  ['wAPGR-5HaxD2HaxD', 'wAP ax LTE7 kit', 'wall', 'white', '2e1G:in@1', 'dc sim', '2.4 5'],
  ['RBwAPR-2nD|wAPR-2nD', 'wAP R / wAP LTE kit', 'wall', 'white', '1e100M:in', 'dc sim', '2.4'],
  ['RBwAPGR-5HacD2HnD', 'wAP R ac', 'wall', 'white', '1e1G:in', 'dc sim', '2.4 5', 'no spec table: all of it'],
  ['RBwAPG-60ad', 'wAP 60G', 'wall', 'white', '1e1G:in', '', '60', 'no spec table: all of it'],

  // outdoor CPE, links and sector APs
  ['RBSXTsq5nD', 'SXTsq Lite5', 'outdoor', 'white', '1e100M:in', '', '5'],
  ['RBSXTsq2nD', 'SXTsq Lite2', 'outdoor', 'white', '1e100M:in', '', '2.4'],
  ['RBSXTsqG-5acD', 'SXTsq 5 ac', 'outdoor', 'white', '1e1G:in', '', '5', 'no spec table: all of it'],
  ['SXTsq-5axD', 'SXTsq 5 ax', 'outdoor', 'white', '1e1G:in', '', '5'],
  ['RBSXT5nDr2', 'SXT Lite5', 'outdoor', 'white', '1e100M:in', '', '5'],
  ['RBSXTG-5HPacD-SA', 'SXT SA5 ac', 'outdoor', 'white', '1e1G:in', 'usbA', '5'],
  ['SXTR|RBSXTR', 'SXT LTE kit', 'outdoor', 'white', '2e100M:in@1:out@2', 'sim', ''],
  ['RBLHG-5nD', 'LHG 5', 'outdoor', 'white', '1e100M:in', '', '5'],
  ['RBLHG-2nD', 'LHG 2', 'outdoor', 'white', '1e100M:in', '', '2.4', 'no spec table: all of it'],
  ['RBLHG-5HPnD-XL', 'LHG XL HP5', 'outdoor', 'white', '1e100M:in', '', '5'],
  ['RBLHGG-5acD', 'LHG 5 ac', 'outdoor', 'white', '1e1G:in', '', '5', 'no spec table: all of it'],
  ['RBLHGG-5acD-XL', 'LHG XL 5 ac', 'outdoor', 'white', '1e1G:in', '', '5', 'no spec table: all of it'],
  ['LHG-5axD', 'LHG 5 ax', 'outdoor', 'white', '1e1G:in', '', '5'],
  ['LHG-5axD-XL', 'LHG XL 5 ax', 'outdoor', 'white', '1e1G:in', '', '5'],
  ['LHGGR|RBLHGR', 'LHG LTE kit', 'outdoor', 'white', '1e1G:in', 'sim', ''],
  ['LHGGM', 'LHG LTE18 kit', 'outdoor', 'white', '1e1G:in', 'sim m2', ''],
  ['RBLHGG-60ad', 'LHG 60G', 'outdoor', 'white', '1e1G:in', '', '60', 'no spec table: all of it'],
  ['RBLDF-5nD', 'LDF 5', 'outdoor', 'white', '1e100M:in', '', '5'],
  ['RBDiscG-5acD', 'DISC Lite5 ac', 'outdoor', 'white', '1e1G:in', '', '5', 'no spec table: all of it'],
  ['CubeG-5ac60ay|CubeG-5ac60ad', 'Cube 60 / Wireless Wire Cube', 'outdoor', 'white', '1e1G:in', '', '5 60', 'reported board code'],
  ['RB911G-5HPnD', 'RB911G-5HPnD', 'board', 'silver', '1e1G:in', 'dc', '5'],
  ['RB911G-5HPnD-QRT', 'QRT 5', 'outdoor', 'white', '1e1G:in', '', '5'],
  ['RB911G-5HPacD-NB', 'NetBox 5', 'outdoor', 'silver', '1e1G:in', '', '5'],
  ['RB911G-5HPacD-QRT', 'QRT 5 ac', 'outdoor', 'white', '1e1G:in', '', '5'],
  ['RB911G-2HPnD-12S', 'mANTBox 2 12s', 'outdoor', 'silver', '1e1G:in', 'dc', '2.4'],
  ['RB921GS-5HPacD-15S', 'mANTBox 15s', 'outdoor', 'silver', '1e1G:in 1sfp', 'dc', '5'],
  ['RB921GS-5HPacD-19S', 'mANTBox 19s', 'outdoor', 'silver', '1e1G:in 1sfp', 'dc', '5'],
  ['L22UGS-5HaxD2HaxD-15S', 'mANTBox ax 15s', 'outdoor', 'silver', '1e1G:in 1sfp2.5G', 'dc usbA', '2.4 5'],
  ['L11UG-5HaxD', 'L11UG-5HaxD', 'board', 'silver', '1e1G:in', 'dc usbA', '5'],
  ['L11UG-5HaxD-NB', 'NetBox 5 ax', 'outdoor', 'silver', '1e1G:in', 'usbA', '5'],
  ['RB922UAGS-5HPacD', 'RB922UAGS-5HPacD', 'board', 'silver', '1e1G:in 1sfp', 'dc usbA sim', '5'],
  ['RB922UAGS-5HPacD-NM', 'NetMetal 5', 'outdoor', 'silver', '1e1G:in 1sfp', 'usbA sim', '5'],
  ['L23UGSR-5HaxD2HaxD', 'L23UGSR-5HaxD2HaxD', 'board', 'silver', '1e1G:in 1sfp2.5G', 'dc usbA sim', '2.4 5'],
  ['L23UGSR-5HaxD2HaxD-NM', 'NetMetal ax', 'outdoor', 'silver', '1e1G:in 1sfp2.5G', 'dc usbA sim', '2.4 5'],
  ['RBD23UGS-5HPacD2HnD-NM', 'NetMetal ac²', 'outdoor', 'silver', '1e1G:in 1sfp', 'usbA', '2.4 5', 'no spec table: all of it'],
  ['RB912UAG-5HPnD', 'RB912UAG-5HPnD', 'board', 'silver', '1e1G:in', 'dc usbA sim', '5'],
  ['RB912UAG-2HPnD', 'RB912UAG-2HPnD', 'board', 'silver', '1e1G:in', 'dc usbA sim', '2.4'],
  ['RB912UAG-5HPnD-OUT', 'BaseBox 5', 'outdoor', 'silver', '1e1G:in', 'usbA sim', '5'],
  ['RB912UAG-2HPnD-OUT', 'BaseBox 2', 'outdoor', 'silver', '1e1G:in', 'usbA sim', '2.4', 'no spec table: all of it'],
  ['RBOmniTikG-5HacD', 'OmniTIK 5 ac', 'outdoor', 'white', '5e1G:in@1:out@5', 'usbA', '5', 'no spec table: all of it'],
  ['RBOmniTikPG-5HacD', 'OmniTIK 5 PoE ac', 'outdoor', 'white', '1e1G:in 4e1G:out', 'usbA', '5'],
  ['RBGrooveGA-52HPacn', 'GrooveA 52 ac', 'outdoor', 'silver', '1e1G:in', '', '2.4 5'],
  ['RBGroove52HPn', 'Groove 52', 'outdoor', 'silver', '1e100M:in', '', '2.4 5', 'no spec table: all of it'],
  ['RBMetalG-52SHPacn', 'Metal 52 ac', 'outdoor', 'silver', '1e1G:in', '', '2.4 5'],
  ['ATLGM', 'ATL (LTE18 / 5G)', 'outdoor', 'white', '1e1G:in', 'sim m2', ''],
  ['LAMPGM', 'LAMP 5G', 'outdoor', 'white', '1e1G:in', 'sim m2', ''],
  ['LtAP-2HnD|RBLtAP-2HnD', 'LtAP', 'outdoor', 'black', '1e1G:in', 'dc usbA sim con', '2.4'],
  ['LtAP-5HaxT2HaxD', 'LtAP ax', 'outdoor', 'black', '3e1G:in@1', 'dc terminal usbA sim con', '2.4 5', 'PoE-in port'],
  ['RB912R-2nD-LTm', 'LtAP mini', 'outdoor', 'white', '1e100M:in', 'dc usbm sim con', '2.4'],

  // IoT
  ['RB924i-2nD-BT5|RB924iR-2nD-BT5', 'KNOT', 'wall', 'white', '2e100M:in@1:out@2', 'dc usbm usbM sim con', '2.4'],
  ['L14G-2ax-BT5-HL9|L14G-2ax-BT5-LR8', 'KNOT Gateway', 'wall', 'white', '1e1G:in', 'terminal sim', '2.4'],
  ['CME22-2n-BG77', 'CME Gateway', 'wall', 'white', '2e100M:in@1:out@2', 'terminal sim', '2.4'],
]

const SPEED: Record<string, string> = { sfp: '1G', 's+': '10G', s28: '25G', 'q+': '40G', q28: '100G', combo: '1G' }
const KIND: Record<string, PortKind> = { e: 'ether', sfp: 'sfp', 's+': 'sfp+', s28: 'sfp28', 'q+': 'qsfp+', q28: 'qsfp28', combo: 'combo' }
const TOKEN = /^(\d+)(e|sfp|s\+|s28|q\+|q28|combo)(100M|1G|2\.5G|5G|10G)?((?::(?:in|out|io)(?:@[\d,]+)?)*)(\/2)?(?:#(\d+))?$/

// "1e1G:in 4e1G" -> one PortGroup per token; numbering per kind continues across groups unless #n restarts it
export function parsePorts(spec: string): PortGroup[] {
  const next: Partial<Record<PortKind, number>> = {}
  return spec.split(/\s+/).filter(Boolean).map((t) => {
    const m = t.match(TOKEN)
    if (!m) throw new Error(`bad port group "${t}"`)
    const kind = KIND[m[2]]
    const count = +m[1]
    const start = m[6] ? +m[6] : next[kind] ?? 1
    next[kind] = start + count
    let poe: Poe | undefined
    const poeAt: Record<number, Poe> = {}
    for (const [, p, at] of m[4].matchAll(/:(in|out|io)(?:@([\d,]+))?/g)) {
      if (!at) poe = p as Poe
      else for (const n of at.split(',')) { if (+n < 1 || +n > count) throw new Error(`bad PoE port in "${t}"`); poeAt[+n] = p as Poe }
    }
    return {
      kind, count, speed: m[3] ?? SPEED[m[2]] ?? '1G', ...(poe ? { poe } : {}), ...(Object.keys(poeAt).length ? { poeAt } : {}),
      rows: m[5] ? 2 : 1, start,
    }
  })
}

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
// RouterOS reports the board code; product codes add packaging suffixes (-IN, RM, -TC) and kits add "&modem"
const toMatch = (codes: string[]) => new RegExp(`^(?:${codes.map(escape).join('|')})(?:-?(?:IN|RM|TC|EM))?(?:&.+)?$`)
const POWER: Power[] = ['dc', 'dc2', 'psu', '2psu', 'terminal', 'usbc', 'usbm']

export const DEVICES: DeviceModel[] = ROWS.map(([codes, name, form, body, ports, extras, wifi, unsure]) => {
  const x = extras.split(/\s+/).filter(Boolean)
  const list = codes.split('|')
  return {
    codes: list, match: toMatch(list), name, form, body, groups: parsePorts(ports),
    usb: x.flatMap((t) => (t === 'usbA' ? ['A' as const] : t === 'usbC' ? ['C' as const] : t === 'usbM' ? ['micro' as const] : [])),
    sd: x.includes('sd'), m2: x.includes('m2'), console: x.includes('con') || x.includes('db9'), ...(x.includes('db9') ? { consoleKind: 'db9' as const } : {}), lcd: x.includes('lcd'), sim: x.includes('sim'),
    swos: x.includes('swos'), power: POWER.filter((p) => x.includes(p)), wifi: wifi.split(/\s+/).filter(Boolean),
    ...(unsure ? { unsure } : {}),
  }
})

/** "RouterBOARD 951G-2HnD " → "RB951G-2HnD": trimmed, the long prefix shortened, spaces removed. */
export const normModel = (s: string) => s.trim().replace(/^RouterBOARD\s*/i, 'RB').replace(/\s+/g, '')
const normName = (s: string) => s.trim().toLowerCase().replace(/\^2/g, '²').replace(/\^3/g, '³').replace(/\s+/g, '')
const ci = new Map<DeviceModel, RegExp>()
const icase = (d: DeviceModel) => ci.get(d) ?? (ci.set(d, new RegExp(d.match.source, 'i')), ci.get(d)!)

/** The catalogue row for a board code (case-insensitive), else for the board-name RouterOS reports ("hAP ac^2"). */
export function deviceOf(model?: string, board?: string): DeviceModel | undefined {
  const m = model ? normModel(model) : ''
  const byCode = m ? DEVICES.find((d) => d.match.test(m)) ?? DEVICES.find((d) => icase(d).test(m)) : undefined
  if (byCode || !board?.trim()) return byCode
  const b = normName(board)
  return DEVICES.find((d) => normName(d.name) === b)
}

export const BODY: Record<Body, string> = { white: '#f2f2ef', black: '#2b2d31', silver: '#c9ccd1', red: '#a3262d' }

/** One physical port on the drawing, in panel order. name = RouterOS default-name (QSFP: its first lane). */
export type Slot = {
  name: string
  lanes: string[] // every default-name the slot can carry (a QSFP breaks out into -1…-4)
  iface?: string // the interface's current name, when the router lists one with this default-name
  kind: PortKind
  speed?: string
  poe?: Poe
  group: number
  row: 0 | 1
  col: number // column within its group
  label: string
}

const nameOf = (kind: PortKind, n: number) =>
  ({ ether: `ether${n}`, sfp: `sfp${n}`, 'sfp+': `sfp-sfpplus${n}`, sfp28: `sfp28-${n}`, 'qsfp+': `qsfpplus${n}-1`, qsfp28: `qsfp28-${n}-1`, combo: `combo${n}` })[kind]
const labelOf = (kind: PortKind, n: number) =>
  ({ ether: `${n}`, sfp: `SFP${n}`, 'sfp+': `S+${n}`, sfp28: `S28-${n}`, 'qsfp+': `Q+${n}`, qsfp28: `Q${n}`, combo: `C${n}` })[kind]
const PREFIX: [PortKind, RegExp][] = [['sfp+', /^sfp-sfpplus/], ['sfp28', /^sfp28-/], ['sfp', /^sfp/], ['qsfp+', /^qsfpplus/], ['qsfp28', /^qsfp28-/], ['combo', /^combo/], ['ether', /^ether/]]
/** The printed label for a port the catalogue doesn't place: kind prefix off, then its number ('sfp28-1' → 'S28-1'). */
export function unplacedLabel(d: string): string {
  const [kind, re] = PREFIX.find(([, r]) => r.test(d)) ?? []
  const n = kind && re ? d.replace(re, '').match(/^(\d+)/)?.[1] : undefined
  return kind && n ? labelOf(kind, +n) : d
}
export const kindOf = (defaultName: string): PortKind =>
  defaultName.startsWith('sfp-sfpplus') ? 'sfp+' : defaultName.startsWith('sfp28') ? 'sfp28' : defaultName.startsWith('sfp') ? 'sfp'
    : defaultName.startsWith('qsfpplus') ? 'qsfp+' : defaultName.startsWith('qsfp28') ? 'qsfp28' : defaultName.startsWith('combo') ? 'combo' : 'ether'

export type Ether = { name?: string; 'default-name'?: string }

/**
 * Physical ports in panel order, each with its RouterOS default-name and (when the router lists it) the interface's
 * current name, so callers can colour a slot by that interface's state. Interfaces the catalogue doesn't place
 * (an unknown model, a port it misses) are appended as one more group, so nothing the router has goes missing.
 */
export function portsOf(face: { groups?: PortGroup[]; ports?: number }, ethernet: Ether[] = []): Slot[] {
  // explicit default-names first; an interface without one is keyed by its name, or kept aside when that name is
  // another port's default-name, so no interface the router lists goes missing
  const byDefault = new Map<string, string>()
  const aside: string[] = []
  for (const e of ethernet) if (e?.name && e['default-name']) byDefault.set(e['default-name'], e.name)
  for (const e of ethernet) if (e?.name && !e['default-name']) { if (byDefault.has(e.name)) aside.push(e.name); else byDefault.set(e.name, e.name) }
  const groups = face.groups ?? (byDefault.size ? [] : parsePorts(`${Math.max(1, face.ports ?? 0)}e`))
  const slots: Slot[] = []
  groups.forEach((g, gi) => {
    for (let i = 0; i < g.count; i++) {
      const n = g.start + i
      const name = nameOf(g.kind, n)
      const lanes = g.kind === 'qsfp+' || g.kind === 'qsfp28' ? [1, 2, 3, 4].map((l) => name.replace(/-1$/, `-${l}`)) : [name]
      const iface = lanes.map((l) => byDefault.get(l)).find(Boolean)
      const poe = g.poeAt?.[i + 1] ?? g.poe
      slots.push({
        name, lanes, ...(iface ? { iface } : {}), kind: g.kind, speed: g.speed, ...(poe ? { poe } : {}),
        group: gi, row: g.rows === 2 ? ((i % 2) as 0 | 1) : 0, col: g.rows === 2 ? Math.floor(i / 2) : i, label: labelOf(g.kind, n),
      })
    }
  })
  const placed = new Set(slots.flatMap((s) => s.lanes))
  ;[...[...byDefault].filter(([d]) => !placed.has(d)), ...aside.map((n) => [n, n] as const)].forEach(([d, iface], i) => {
    slots.push({ name: d, lanes: [d], iface, kind: kindOf(d), group: groups.length, row: 0, col: i, label: unplacedLabel(d) })
  })
  return slots
}
