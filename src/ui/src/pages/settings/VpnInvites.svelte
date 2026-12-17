<script lang="ts">
  // One-time VPN invite links (server: invites.rs). Made from "Connect a device" once its peer is sent for review;
  // listed here without their token or profile. Revoking deletes the invite, then offers to remove its peer through
  // Safe apply, like any other router change.
  import { onMount } from 'svelte'
  import { api } from '../../lib/backend'
  import { isBackend, raw } from '../../lib/data'
  import { review } from '../../lib/apply.svelte'
  import { expiresIn } from '../../lib/invite'
  import Section from '../../lib/ui/Section.svelte'

  type Inv = { id: string; name: string; publicKey: string; created: number; expires: number; redeemed: number | null; by: string; status: 'waiting' | 'used' | 'expired' }
  let list = $state<Inv[]>([])
  let err = $state('')
  const peers: any[] = raw.wgPeers ?? []
  const load = () => api<Inv[]>('/invites').then((l) => { list = l; err = '' }).catch((e) => (err = (e as Error).message))
  onMount(() => {
    if (!isBackend) return
    load()
    // Connect a device announces a new invite
    addEventListener('tik-invites', load)
    return () => removeEventListener('tik-invites', load)
  })
  async function revoke(i: Inv) {
    try {
      const r = await api<{ publicKey: string }>(`/invites?id=${encodeURIComponent(i.id)}`, { method: 'DELETE' })
      await load()
      if (peers.some((p) => p['public-key'] === r.publicKey)) review(`Remove WireGuard peer ${i.name}`, [`/interface/wireguard/peers/remove [find public-key="${r.publicKey}"]`], { kind: 'remove-wireguard-peer', public_key: r.publicKey })
    } catch (e) { err = (e as Error).message }
  }
  const label = (i: Inv) => (i.status === 'waiting' ? `Waiting, expires ${expiresIn(i.expires)}` : i.status === 'used' ? `Used ${new Date((i.redeemed ?? 0) * 1000).toLocaleString()}` : 'Expired')
</script>

{#if isBackend}
<Section title="Invite links" desc="One-time links that give a device its VPN profile, made from Add device. A link works once and expires (24 hours unless you chose otherwise). Revoking a link also offers to remove its device.">
  {#if list.length}
    <table><thead><tr><th>Device</th><th>State</th><th>Made by</th><th><span class="sr">Actions</span></th></tr></thead>
      <tbody>{#each list as i}<tr class="nohover"><td><b>{i.name}</b></td><td><span class="pill" class:ok={i.status === 'used'}>{label(i)}</span></td><td class="small">{i.by}</td>
        <td class="r"><button class="btn small" aria-label="Revoke the invite for {i.name}" onclick={() => revoke(i)}>{i.status === 'waiting' ? 'Revoke' : 'Remove'}</button></td></tr>{/each}</tbody></table>
  {:else}<p class="muted small">No invite links. In Add device, send the device for review, then choose "Send a one-time link".</p>{/if}
  <div aria-live="polite">{#if err}<p class="muted small" role="alert">{err}</p>{/if}</div>
</Section>
{/if}

<style>
  .r { text-align: right; }
  .small { font-size: 12px; }
  .sr { position: absolute; left: 0; top: 0; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
</style>
