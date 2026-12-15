<script lang="ts">
  // A client's uploaded picture (prefs.photos, 64x64 data URL checked by the server) or else its icon.
  // Decorative: the client's name is always next to it, so the picture has an empty alt.
  import Icon from './Icon.svelte'
  import { prefs, iconOf } from './live.svelte'

  let { client, size = 18 }: { client: { mac: string; kind: string }; size?: number } = $props()
  const photo = $derived(prefs.photos[client.mac])
</script>

{#if photo}<img class="photo" src={photo} alt="" />{:else}<Icon name={iconOf(client)} {size} />{/if}

<style>
  /* fills the surrounding .icon-box */
  .photo { width: 100%; height: 100%; object-fit: cover; border-radius: inherit; display: block; }
</style>
