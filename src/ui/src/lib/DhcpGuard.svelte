<script lang="ts">
  // DHCP Guarding on the Ports page: the bridge drops DHCP offers from untrusted ports (bridge dhcp-snooping).
  // Trusted ports are picked on the port drawing (PortMap with onpick); tikontrol suggests the port toward the
  // DHCP server and the WAN / uplink ports (lib/dhcpguard.ts). Every change goes through Safe apply.
  import { raw } from './data'
  import { review } from './apply.svelte'
  import { dhcpGuard, guardProblem } from './dhcpguard'
  import PortMap from './PortMap.svelte'
  import Section from './ui/Section.svelte'
  import Icon from './Icon.svelte'
  import { untrack } from 'svelte'

  const g = dhcpGuard(raw)
  let trusted = $state<string[]>(untrack(() => (g ? (g.on ? g.trusted : [...new Set([...g.trusted, ...g.suggested.map((s) => s.port)])]) : [])))
  const why = (p: string) => g?.suggested.find((s) => s.port === p)?.why ?? (g?.trusted.includes(p) ? 'trusted now' : 'picked by you')
  const problem = $derived(g ? guardProblem(g, trusted) : '')
  const same = $derived(!!g && g.on && trusted.length === g.trusted.length && trusted.every((t) => g.trusted.includes(t)))
  function pick(name: string) {
    if (!g?.ports.includes(name)) return
    trusted = trusted.includes(name) ? trusted.filter((t) => t !== name) : [...g.ports.filter((p) => p === name || trusted.includes(p))]
  }
  function turnOn() {
    if (!g) return
    const cmds = [...g.ports.map((p) => `/interface/bridge/port/set [find interface="${p}"] trusted=${trusted.includes(p) ? 'yes' : 'no'}`), `/interface/bridge/set [find name="${g.bridge}"] dhcp-snooping=yes`]
    review(`DHCP Guarding on ${g.bridge}`, cmds, { kind: 'dhcp-snooping', bridge: g.bridge, enabled: true, trusted })
  }
  function turnOff() {
    if (g) review(`DHCP Guarding off on ${g.bridge}`, `/interface/bridge/set [find name="${g.bridge}"] dhcp-snooping=no`, { kind: 'dhcp-snooping', bridge: g.bridge, enabled: false })
  }
</script>

{#if g}
  <Section title="DHCP Guarding" desc="The bridge drops DHCP offers that come in on an untrusted port, so a rogue DHCP server (a spare home router plugged in by mistake) can't hand out addresses. Pick the trusted ports on the drawing." ros="/interface/bridge/print; /interface/bridge/port/print">
    {#snippet actions()}<span class="pill" class:ok={g.on}>{g.on ? 'On' : 'Off'}</span>{/snippet}
    {#if !g.supported}
      <p class="muted small">This router reports no DHCP snooping setting on {g.bridge} (older RouterOS), so DHCP Guarding isn't available.</p>
    {:else}
      <PortMap mini highlight={trusted} caption="Trusted for DHCP" onpick={pick} />
      <ul class="small trusted" aria-live="polite">
        {#each trusted as p}<li><b>{p}</b> <span class="muted">{why(p)}</span> <button class="plain" aria-label="Don't trust {p}" onclick={() => pick(p)}><Icon name="close" size={12} /></button></li>
        {:else}<li class="muted">No trusted port: {g.localServer ? `only this router's own DHCP server on ${g.bridge} is answered.` : 'nothing is answered.'}</li>{/each}
      </ul>
      <p class="muted tiny">{g.localServer ? `This router serves DHCP on ${g.bridge}: trust only ports toward another DHCP server or relay.` : `This router serves no DHCP on ${g.bridge}: trust the port toward the router that does.`} Click a port on the drawing to trust it or not.</p>
      <div class="warnbox small" role="note"><Icon name="alert" size={14} /> High risk: if the DHCP server is behind a port that isn't trusted, devices stop getting addresses (new devices at once, the others when their lease runs out). Safe apply reverts after 5 minutes unless you keep it, but leases last longer: before you keep it, renew a DHCP client (or plug in a new device) and check it gets an address.</div>
      {#if problem}<p class="small bad" role="alert">{problem}</p>{/if}
      <div class="row r">
        {#if g.on}<button class="btn" onclick={turnOff}>Turn off</button>{/if}
        <button class="btn primary" disabled={!!problem || same} onclick={turnOn}>{g.on ? 'Review trusted ports' : 'Review & turn on'}</button>
      </div>
    {/if}
  </Section>
{/if}

<style>
  .trusted { list-style: none; margin: 8px 0; padding: 0; line-height: 1.8; }
  .r { justify-content: flex-end; gap: 8px; }
  .bad { color: var(--bad); }
  .warnbox { display: flex; gap: 8px; align-items: center; padding: 8px 10px; border-radius: 8px; background: color-mix(in srgb, var(--warn) 14%, transparent); color: var(--warn); margin: 8px 0; }
</style>
