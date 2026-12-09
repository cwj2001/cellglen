// First-party component symbols. Geometry only: Mermaid owns all labels and links.
// Registered through https://mermaid.js.org/config/icons.html; no external icon assets.
export function iconPack(theme) {
  const accent = theme.primaryBorderColor;
  const surface = theme.primaryColor;
  const side = theme.tertiaryColor;
  const ink = theme.primaryTextColor;
  const group = body => `<g fill="none" stroke="${accent}" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round">${body}</g>`;
  const application = group(`
    <path d="M8 14 16 7h41v38l-8 8" fill="${side}"/>
    <rect x="7" y="14" width="42" height="39" rx="2" fill="${surface}"/>
    <path d="M7 24h42"/>
    <circle cx="13" cy="19" r="1" fill="${accent}" stroke="none"/><circle cx="18" cy="19" r="1" fill="${accent}" stroke="none"/>
    <path d="m20 32-6 6 6 6m16-12 6 6-6 6m-5-15-6 18" stroke="${ink}"/>
  `);
  const controller = group(`
    <path d="M8 26 32 12 56 26v14L32 54 8 40Z" fill="${side}"/>
    <path d="m8 26 24 14 24-14-24-14Z" fill="${surface}"/>
    <path d="M32 40v14m-19-17 8 5"/>
    <path d="m25 24 7-4 7 4v7l-7 4-7-4Z" fill="${side}" stroke="${ink}"/>
    <path d="m25 24 7 4 7-4m-7 4v7M32 16v4m-15 5 8 3m14 0 8-3M32 35v4"/>
  `);
  const relay = group(`
    <path d="m7 27 24-14 26 15v12L33 54 7 39Z" fill="${side}"/>
    <path d="m7 27 26 15 24-14-26-15Z" fill="${surface}"/>
    <path d="M33 42v12m-19-17 5 3m4-1 5 3"/>
    <path d="m17 27 18-10m-6 0h6v6m12 6-18 10m0-6v6h6" stroke="${ink}" stroke-width="1.9"/>
  `);
  const database = group(`
    <path d="M10 17v29c0 5 10 9 22 9s22-4 22-9V17" fill="${surface}"/>
    <ellipse cx="32" cy="17" rx="22" ry="9" fill="${side}"/>
    <path d="M10 31c0 5 10 9 22 9s22-4 22-9m-44 15c0 5 10 9 22 9s22-4 22-9"/>
  `);
  const host = group(`
    <path d="M10 18 32 5 55 18v28L32 59 10 46Z" fill="${side}"/>
    <path d="m10 18 22 13 23-13L32 5Z" fill="${surface}"/>
    <path d="M32 31v28m-22-41 22 13"/>
    <path d="m15 30 7-4 7 4v9l-7 4-7-4Z" fill="${surface}"/>
    <path d="m15 30 7 4 7-4m-7 4v9" stroke="${ink}"/>
    <path d="m39 35 10-6m-10 14 10-6"/>
    <circle cx="48" cy="45" r="1.3" fill="${accent}" stroke="none"/>
  `);
  return { prefix: 'cellglen', width: 64, height: 64, icons: Object.fromEntries(Object.entries({application,controller,relay,database,host}).map(([name,body])=>[name,{body}])) };
}
