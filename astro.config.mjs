// @ts-check
import { execFileSync } from 'node:child_process';
import { defineConfig, fontProviders } from 'astro/config';
import { unified } from '@astrojs/markdown-remark';
import sitemap from '@astrojs/sitemap';
import starlight from '@astrojs/starlight';

const site = 'https://biandratti.github.io';
const base = '/huginn-net';
const social = `${site}${base}/social.png`;

// The date of the last commit of a page, for the sitemap. Without commits, the page has no date.
const lastCommit = (url) => {
  const page = new URL(url).pathname.slice(base.length + 1).replace(/\/$/, '');
  const files = page === '' ? ['src/pages/index.astro'] : [`src/content/docs/${page}.md`, `src/content/docs/${page}.mdx`];
  return execFileSync('git', ['log', '-1', '--format=%cI', '--', ...files], { encoding: 'utf8' }).trim();
};

export default defineConfig({
  site,
  base,
  trailingSlash: 'always',
  // Downloaded in the build and served from this site: faster, and no visitor data goes to Google.
  fonts: [
    {
      provider: fontProviders.google(),
      name: 'Schibsted Grotesk',
      cssVariable: '--font-grotesk',
      weights: ['400 800'],
      styles: ['normal'],
      subsets: ['latin'],
      fallbacks: ['system-ui', 'sans-serif'],
    },
    {
      provider: fontProviders.google(),
      name: 'JetBrains Mono',
      cssVariable: '--font-code',
      weights: ['400 600'],
      styles: ['normal'],
      subsets: ['latin'],
      fallbacks: ['ui-monospace', 'Menlo', 'Consolas', 'monospace'],
    },
  ],
  markdown: {
    // Astro's default `satteri()` processor doesn't run `remarkPlugins`.
    // `unified()` lets Starlight append its own remark plugins.
    processor: unified(),
  },
  vite: {
    server: {
      watch: {
        // Avoid watching Cargo build output (huge file counts, unrelated
        // to the docs site); prevents ENOSPC from exhausting inotify watches.
        ignored: ['**/target/**'],
      },
    },
  },
  integrations: [
    sitemap({
      serialize(item) {
        const date = lastCommit(item.url);
        return date === '' ? item : { ...item, lastmod: date };
      },
    }),
    starlight({
      title: 'Huginn Net',
      description:
        'Passive TCP, HTTP and TLS fingerprinting in Rust.',
      titleDelimiter: '·',
      logo: {
        src: './src/assets/logo.png',
        alt: 'Huginn Net',
        replacesTitle: false,
      },
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/biandratti/huginn-net',
        },
      ],
      customCss: ['./src/styles/palette.css', './src/styles/custom.css'],
      head: [
        { tag: 'meta', attrs: { property: 'og:image', content: social } },
        { tag: 'meta', attrs: { property: 'og:image:width', content: '1200' } },
        { tag: 'meta', attrs: { property: 'og:image:height', content: '630' } },
        { tag: 'meta', attrs: { property: 'og:image:alt', content: 'Huginn Net: every connection says what opened it' } },
        { tag: 'meta', attrs: { name: 'theme-color', content: '#fafaf9', media: '(prefers-color-scheme: light)' } },
        { tag: 'meta', attrs: { name: 'theme-color', content: '#1a1e25', media: '(prefers-color-scheme: dark)' } },
        { tag: 'link', attrs: { rel: 'apple-touch-icon', href: `${base}/apple-touch-icon.png` } },
        {
          tag: 'script',
          attrs: { src: `${base}/live-crate-versions.js`, defer: true },
        },
      ],
      favicon: '/favicon.ico',
      lastUpdated: true,
      tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 4 },
      components: {
        Footer: './src/components/StarlightSiteFooter.astro',
        Head: './src/components/Head.astro',
      },
      sidebar: [
        { label: 'Home', link: '/' },
        {
          label: 'Getting started',
          items: [
            { label: 'Overview', slug: 'docs/overview' },
            { label: 'Ecosystem', slug: 'docs/ecosystem' },
            { label: 'Matching', slug: 'docs/matching' },
            { label: 'Differences from p0f', slug: 'docs/differences-from-p0f' },
            { label: 'Quick example', slug: 'docs/quick-example' },
            { label: 'Live capture and files', slug: 'docs/capture' },
          ],
        },
        {
          label: 'Protocols',
          items: [
            { label: 'TCP SYN and SYN+ACK packets', slug: 'docs/syn-ack-packet' },
            { label: 'TCP MTU', slug: 'docs/mtu' },
            { label: 'TCP Uptime', slug: 'docs/uptime' },
            { label: 'HTTP request and response', slug: 'docs/http' },
            { label: 'HTTPS with a key log', slug: 'docs/https-key-log' },
            { label: 'TLS', slug: 'docs/tls' },
          ],
        },
      ],
    }),
  ],
});
