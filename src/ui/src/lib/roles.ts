// tikontrol's roles, least to most (the server enforces them: src/server/src/roles.rs). The UI only hides
// what a role can't do; a hidden button is never the protection.
export type Role = 'viewer' | 'hotspot' | 'site-admin' | 'admin'
export const ROLES: Role[] = ['viewer', 'hotspot', 'site-admin', 'admin']
export const ROLE_LABEL: Record<Role, string> = { viewer: 'View only', hotspot: 'Hotspot operator', 'site-admin': 'Site admin', admin: 'Admin' }
export const ROLE_HELP: Record<Role, string> = {
  viewer: 'Sees everything and changes nothing but their own names, icons and notes.',
  hotspot: 'Also creates and removes hotspot voucher batches. Nothing else.',
  'site-admin': "Also changes the router through Safe apply and tikontrol's schedules, discovery and alert rules. Can't manage users, credentials, API keys, MCP, alert channels or backups.",
  admin: 'Everything, including users, router credentials and secrets.',
}
/** Unknown or missing roles are below every role. */
export const atLeast = (r: string | null | undefined, min: Role) => ROLES.indexOf(r as Role) >= ROLES.indexOf(min) && ROLES.includes(r as Role)
