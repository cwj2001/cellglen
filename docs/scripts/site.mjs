export const base = process.env.DOCS_BASE || '/'
if (!/^\/(?!\/)(?:[^?#\\]*\/)?$/.test(base)) {
  throw new Error('DOCS_BASE must be an absolute URL path ending in /')
}
export const siteUrl = new URL(base, process.env.DOCS_SITE_URL || 'https://cwj2001.github.io').href
