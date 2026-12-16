<script lang="ts">
  // ponytail: qrcode-generator (~20 KB, no deps) instead of writing a QR encoder
  import qrcode from 'qrcode-generator'
  let { text, size = 168, label = 'QR code' }: { text: string; size?: number; label?: string } = $props()
  const svg = $derived.by(() => { const q = qrcode(0, 'M'); q.addData(text); q.make(); return q.createSvgTag({ cellSize: 4, margin: 2, scalable: true }) })
</script>

<div class="qr" role="img" aria-label={label} style="width:{size}px;height:{size}px">{@html svg}</div>

<style>
  .qr { background: #fff; border-radius: 8px; padding: 4px; }
  .qr :global(svg) { width: 100%; height: 100%; display: block; }
</style>
