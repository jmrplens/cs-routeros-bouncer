// @ts-check
import { defineConfig } from "astro/config";
import starlight from "@astrojs/starlight";
import sitemap from "@astrojs/sitemap";
import rehypeMermaid from "rehype-mermaid";
import fs from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { getLatestRelease, gitAvailable } from "./src/lib/latest-release.mjs";
import { releasePlatforms } from "./src/data/repo-stats.mjs";

const docsRoot = fileURLToPath(new URL(".", import.meta.url));
const siteBase = "/cs-routeros-bouncer";

/**
 * Resolve the newest git commit date for the content file backing a given
 * sitemap URL, so `sitemap-0.xml` carries real per-page `<lastmod>` values
 * instead of Starlight's default (which omits `lastmod` entirely).
 * @param {string} pathname
 * @returns {string | undefined}
 */
function getLastmod(pathname) {
	if (!gitAvailable()) return undefined;
	const slug = pathname
		.replace(new RegExp(`^${siteBase}/?`), "")
		.replace(/\/$/, "");
	const candidates =
		slug === ""
			? ["src/content/docs/index.mdx"]
			: [`src/content/docs/${slug}.mdx`, `src/content/docs/${slug}/index.mdx`];
	for (const relativePath of candidates) {
		try {
			const output = execFileSync(
				"git",
				["log", "-1", "--format=%cI", "--", relativePath],
				{ cwd: docsRoot, encoding: "utf-8" },
			).trim();
			if (output) return output;
		} catch {
			// Try the next candidate path.
		}
	}
	return undefined;
}

const latestRelease = getLatestRelease();

// Load RouterOS TextMate grammar for syntax highlighting
const routerosGrammarURL = new URL(
	"./src/languages/routeros.tmLanguage.json",
	import.meta.url,
);

/** @returns {Record<string, unknown>} */
function loadRouterOSGrammar() {
	try {
		return JSON.parse(fs.readFileSync(routerosGrammarURL, "utf-8"));
	} catch (error) {
		throw new Error(
			`Failed to load RouterOS TextMate grammar from ${routerosGrammarURL}`,
			{
				cause: error,
			},
		);
	}
}

const routerosGrammar = loadRouterOSGrammar();

/** @returns {import('astro').AstroIntegration} */
function routerosLanguage() {
	return {
		name: "routeros-language",
		hooks: {
			"astro:config:setup": ({ updateConfig }) => {
				updateConfig({
					markdown: {
						shikiConfig: {
							langs: [
								{
									...routerosGrammar,
									// Keep these explicit aliases even if the grammar provides its own names.
									aliases: ["routeros", "mikrotik", "rsc"],
								},
							],
						},
					},
				});
			},
		},
	};
}

// --- Canonical identity --------------------------------------------------
// The `#person` entity is no longer restated here; it is fetched from its
// single source of truth on jmrp.io and spliced into the graph verbatim. Every
// property this site used to hand-copy (jobTitle, description, image, sameAs,
// alternateName) had to be kept in sync by hand across five project sites, and
// it drifted: two ended up publishing values that contradicted the canonical
// node, one an avatar URL that had started returning 404.
//
// Fetched from raw.githubusercontent.com rather than https://jmrp.io on
// purpose: this build runs on a CI runner, and jmrp.io sits behind Cloudflare,
// CrowdSec and a MikroTik bouncer, where a blocked runner IP would silently
// degrade this site to a stale snapshot. GitHub serves the same bytes and is
// already a hard dependency of the build: the checkout comes from it.
const CANONICAL_IDENTITY_URL =
	"https://raw.githubusercontent.com/jmrplens/jmrp.io/main/public/identity/person.jsonld";

// There is NO committed fallback, and that is the point (2026-09-15). The
// snapshot that used to sit here was a second copy of the canonical document,
// refreshed by a commit into this repository every time the original changed,
// which is the very hand-sync this arrangement exists to remove. Fetching was
// always the primary path; the copy only added history noise and something
// that could drift.
//
// A build that cannot read the canonical document now FAILS instead of
// publishing an identity it could not verify. That costs little: the document
// is served by the same host the checkout came from, so unreachable means
// there is no build to ship either way.

// The live document. Falls back to the snapshot only on a fetch failure.
const identityDocument = await fetch(CANONICAL_IDENTITY_URL, {
	signal: AbortSignal.timeout(10_000),
})
	.then((response) =>
		response.ok
			? response.json()
			: Promise.reject(new Error(`HTTP ${response.status}`)),
	)
	.then((document) => {
		// Parsing is not verifying: an error page can be valid JSON, and so is
		// `{}`. Without this, a document that parsed but is not the Person node
		// was spliced into the graph verbatim, leaving an entity with no `@id`
		// and no `@type`. The shape is checked, not the id: hard-coding the
		// canonical id here would put back the copy this arrangement removed.
		const id = document?.["@id"];
		if (document?.["@type"] !== "Person" || typeof id !== "string" || !id) {
			throw new Error(
				`the document is not a Person node ` +
					`(@type=${JSON.stringify(document?.["@type"])}, ` +
					`@id=${JSON.stringify(id)})`,
			);
		}
		return document;
	})
	.catch((error) => {
		throw new Error(
			`[identity] Canonical Person entity unusable: ` +
				`${error.message}. The build stops here on purpose: this ` +
				`site publishes the canonical identity or it does not build.`,
			{ cause: error },
		);
	});

// `@context` is stripped: the document is standalone, but here it becomes one
// node of a graph that already declares the context once. Filtered rather
// than rest-destructured so no unused binding is left for linters to flag.
const canonicalPerson = Object.fromEntries(
	Object.entries(identityDocument).filter(([key]) => key !== "@context"),
);

/**
 * Topics specific to this project, kept alongside the canonical expertise list
 * rather than replacing it. `knowsAbout` is multi-valued, so the two sets merge
 * instead of conflicting, which is why these may stay local while the
 * single-valued properties above may not. The full original set is listed, not
 * just the entries the canonical lacks, so this site keeps asserting its own
 * topics even if the canonical list changes.
 */
const projectTopics = [
	{
		"@type": "Thing",
		name: "CrowdSec",
		"@id": "http://www.wikidata.org/entity/Q119526222",
	},
	{
		"@type": "Thing",
		name: "MikroTik RouterOS",
		"@id": "http://www.wikidata.org/entity/Q12036888",
	},
	{
		"@type": "Thing",
		name: "Network security",
		"@id": "http://www.wikidata.org/entity/Q989632",
	},
	{
		"@type": "Thing",
		name: "Go",
		"@id": "http://www.wikidata.org/entity/Q37227",
	},
	{
		"@type": "Thing",
		name: "DevOps",
		"@id": "http://www.wikidata.org/entity/Q3025536",
	},
	{
		"@type": "Thing",
		name: "Firewall",
		"@id": "http://www.wikidata.org/entity/Q80998",
	},
	{
		"@type": "Thing",
		name: "Intrusion detection system",
		"@id": "http://www.wikidata.org/entity/Q745881",
	},
];

/**
 * Reads a `knowsAbout` entry's label, which may be a string or a Thing.
 *
 * @param {string | { name?: string }} topic - Entry from a `knowsAbout` array.
 * @returns {string} The entry's label.
 */
const topicName = (topic) =>
	typeof topic === "string" ? topic : (topic.name ?? "");

/**
 * Canonical topics first, then this project's own, de-duplicated by label
 * (case-insensitively). Canonical entries win a collision because they carry a
 * verified Wikidata `@id`.
 */
const personNode = (() => {
	const canonical = /** @type {(string | { name?: string })[]} */ (
		canonicalPerson.knowsAbout ?? []
	);
	const seen = new Set(canonical.map((t) => topicName(t).toLowerCase()));
	return {
		...canonicalPerson,
		knowsAbout: [
			...canonical,
			...projectTopics.filter((t) => !seen.has(topicName(t).toLowerCase())),
		],
	};
})();

/* --- Mermaid, in the project palette ------------------------------------
 *
 * Every diagram is rendered twice (once light, once dark), and rehype-mermaid
 * wraps the pair in a <picture> whose dark <source> the theme-swap script
 * further down toggles. Both renders are coloured from `src/styles/theme.css`,
 * READ here rather than restated: a hex copied into this file is a second
 * palette, and a second palette drifts the first time the real one moves.
 *
 * In that sheet `:root` carries the DARK palette and `:root[data-theme="light"]`
 * overrides it, so the light palette is base + overrides, the same reading
 * `scripts/check-contrast.mjs` performs on the same file.
 */
const themeSheet = fs.readFileSync(
	new URL("./src/styles/theme.css", import.meta.url),
	"utf8",
);

/**
 * The `--rb-*` stops declared in one top-level block of theme.css.
 *
 * Only blocks whose selector starts a line are read, which is what keeps the
 * indented `:root` overrides inside `@media (prefers-contrast: more)` out: that
 * block is an opt-in override, not the palette this site renders by default.
 *
 * @param {string} selector exact selector text, at the start of a line
 * @returns {Record<string, string>} token name (without the `--rb-` prefix) → hex
 */
function paletteBlock(selector) {
	const source = themeSheet.replaceAll(/\/\*[\s\S]*?\*\//g, "");
	const block = new RegExp(
		`^${selector.replaceAll(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*\\{([^}]*)\\}`,
		"m",
	).exec(source);
	if (block === null) {
		throw new Error(`no \`${selector}\` block in src/styles/theme.css`);
	}
	return Object.fromEntries(
		[...block[1].matchAll(/--rb-([\w-]+):\s*(#[0-9a-fA-F]{3,8})\s*;/g)].map(
			(match) => [match[1], match[2]],
		),
	);
}

const PALETTES = {
	dark: paletteBlock(":root"),
	light: {
		...paletteBlock(":root"),
		...paletteBlock(':root[data-theme="light"]'),
	},
};

/**
 * The mermaid config for one colour scheme.
 *
 * `theme: "base"` is the built-in theme meant to be customised through
 * `themeVariables`; the others derive their own from a handful of seeds and
 * overwrite most of what is passed in. A MISSPELLED variable name is not an
 * error in mermaid: it is dropped in silence and the stock colour ships. Half
 * of that is caught here (every value goes through `stop()`, which throws on a
 * token theme.css does not declare), but nothing checks the KEYS, so after
 * editing this map, decode one built diagram out of `dist/` (the `srcset` of a
 * `<picture><source>` is a percent-encoded SVG) and confirm the palette is
 * really in the SVG's own `<style>` block. A mermaid-stock grey there means a
 * key above is misspelled.
 *
 * When you grep, mind the form: `themeVariables` values survive as the hex
 * written here, but everything routed through `themeCSS` goes through the
 * browser's CSSOM, which rewrites colours: the accent comes out of the build
 * as an `rgb(r, g, b)` triplet rather than the `#rrggbb` theme.css declares, so
 * grepping the SVG for the hex alone reads as a failure when the colour is
 * right there.
 *
 * THE DRAWING CONVENTION, which the diagrams and their legends restate:
 *   SOLID edge  = a WRITE. Router state changes.
 *   DASHED edge = a READ, a filter or a discard. The router is untouched.
 * Line pattern carries it, colour repeats it (`themeCSS` below), and every
 * diagram prints a legend, so the distinction survives greyscale, colour
 * vision deficiency and a black-and-white printout.
 *
 * @param {"dark" | "light"} scheme
 * @returns {Record<string, unknown>} a mermaid config
 */
function mermaidTheme(scheme) {
	const palette = PALETTES[scheme];
	/** @param {string} name */
	const stop = (name) => {
		const value = palette[name];
		if (value === undefined) {
			throw new Error(`theme.css declares no --rb-${name} for ${scheme}`);
		}
		return value;
	};
	return {
		theme: "base",
		themeVariables: {
			background: stop("page"),
			primaryColor: stop("surface-raised"),
			primaryBorderColor: stop("border-strong"),
			primaryTextColor: stop("heading"),
			secondaryColor: stop("surface"),
			secondaryBorderColor: stop("border"),
			secondaryTextColor: stop("heading"),
			tertiaryColor: stop("surface"),
			tertiaryBorderColor: stop("border"),
			tertiaryTextColor: stop("heading"),
			// Solid edges: writes. The highest-emphasis stop the palette has.
			lineColor: stop("heading"),
			textColor: stop("body"),
			mainBkg: stop("surface-raised"),
			nodeBorder: stop("border-strong"),
			nodeTextColor: stop("heading"),
			clusterBkg: stop("surface"),
			clusterBorder: stop("border"),
			titleColor: stop("heading"),
			edgeLabelBackground: stop("page"),
			// Sequence diagrams derive almost nothing from the stops above, and
			// their stock note colour is a yellow that belongs to no palette here.
			actorBkg: stop("surface-raised"),
			actorBorder: stop("border-strong"),
			actorTextColor: stop("heading"),
			actorLineColor: stop("muted"),
			signalColor: stop("heading"),
			signalTextColor: stop("body"),
			labelBoxBkgColor: stop("surface"),
			labelBoxBorderColor: stop("border"),
			labelTextColor: stop("heading"),
			loopTextColor: stop("body"),
			noteBkgColor: stop("accent-soft"),
			// xychart derives NOTHING from the stops above: without an explicit
			// block its first plot colour ships as a cream (#FFF4DD) that is
			// invisible on the light page, which is exactly how the first
			// benchmark chart rendered as axes with no line on them.
			xyChart: {
				backgroundColor: stop("page"),
				titleColor: stop("heading"),
				xAxisTitleColor: stop("body"),
				xAxisLabelColor: stop("body"),
				xAxisTickColor: stop("muted"),
				xAxisLineColor: stop("border-strong"),
				yAxisTitleColor: stop("body"),
				yAxisLabelColor: stop("body"),
				yAxisTickColor: stop("muted"),
				yAxisLineColor: stop("border-strong"),
				plotColorPalette: stop("accent"),
			},
			noteBorderColor: stop("accent"),
			noteTextColor: stop("heading"),
			activationBkgColor: stop("surface-raised"),
			activationBorderColor: stop("border-strong"),
			sequenceNumberColor: stop("page"),
		},
		// The redundant second channel. `lineColor` above paints every edge, so
		// only the read/filter/discard half is re-pointed here, by the pattern
		// class mermaid already puts on it.
		themeCSS: `
			.edge-pattern-dotted,
			.edge-pattern-dashed { stroke: ${stop("accent")} !important; }
		`,
	};
}

export default defineConfig({
	site: "https://docs.jmrp.io/cs-routeros-bouncer",
	base: "/cs-routeros-bouncer",
	// Starlight 0.43 stopped forcing the `where` strategy and follows Astro's
	// default, `attribute`, whose selectors weigh more than `:where()`. Kept as
	// before: the site's own styles were written against `:where()` scoping.
	scopedStyleStrategy: "where",
	markdown: {
		rehypePlugins: [
			[
				rehypeMermaid,
				{
					strategy: "img-svg",
					// A truthy `dark` is what makes rehype-mermaid render the second
					// image and emit <picture><source id="mermaid-dark-…">, which the
					// theme-swap script below keys off. `dark: true` would render that
					// twin with mermaid's STOCK dark theme, so the edge colours would
					// stop matching the legend printed inside every diagram, on the
					// theme this site defaults to. The dark twin of the same config
					// keeps the pair identical apart from the palette.
					dark: mermaidTheme("dark"),
					mermaidConfig: mermaidTheme("light"),
				},
			],
		],
	},
	integrations: [
		routerosLanguage(),
		sitemap({
			i18n: {
				defaultLocale: "en",
				locales: { en: "en", es: "es" },
			},
			serialize(item) {
				const lastmod = getLastmod(new URL(item.url).pathname);
				const result = lastmod ? { ...item, lastmod } : { ...item };
				// The HTML heads emit an x-default hreflang (→ the English page);
				// mirror it in the sitemap so both sources agree, as Google
				// recommends. The integration's i18n option only emits the
				// configured locales, so append x-default here.
				if (Array.isArray(result.links) && result.links.length > 0) {
					const enLink = result.links.find((link) => link.lang === "en");
					if (enLink) {
						result.links = [
							...result.links,
							{ lang: "x-default", url: enLink.url },
						];
					}
				}
				return result;
			},
		}),
		starlight({
			title: "cs-routeros-bouncer",
			description:
				"CrowdSec bouncer for MikroTik RouterOS: automatic firewall management via the RouterOS API",
			defaultLocale: "root",
			locales: {
				root: { label: "English", lang: "en" },
				es: { label: "Español", lang: "es" },
			},
			favicon: "/favicon.svg",
			social: [
				{
					icon: "github",
					label: "GitHub",
					href: "https://github.com/jmrplens/cs-routeros-bouncer",
				},
			],
			editLink: {
				baseUrl:
					"https://github.com/jmrplens/cs-routeros-bouncer/edit/main/docs/",
			},
			lastUpdated: true,
			pagination: true,
			customCss: [
				// The palette sheet goes first, and stays first. It is
				// deliberately unlayered, so its `:root` block beats the tokens
				// Starlight declares inside `@layer starlight.base` without
				// needing `!important`; and it is first so every sheet after it
				// can read the tokens it declares. The rest are single-concern
				// sheets, ordered so later ones may override earlier ones:
				// a11y last, so focus and skip-link styling always wins.
				"./src/styles/theme.css",
				"./src/styles/typography.css",
				"./src/styles/chrome.css",
				// After chrome.css, which already carries two sidebar rules this
				// one must not fight: the aria-current accent edge and the
				// coarse-pointer touch target.
				"./src/styles/sidebar.css",
				"./src/styles/code.css",
				"./src/styles/tables.css",
				"./src/styles/home.css",
				"./src/styles/rules.css",
				// Figures: the box around a mermaid diagram, and the light/dark
				// image pairs ThemeImage.astro renders. It reaches no diagram
				// internals: those are an <img> with an SVG data URI, coloured
				// at build time by the mermaid config near the top of this file.
				"./src/styles/diagram.css",
				// The lockup, after the sheets whose header and type rules it has
				// to win against. It is the mark's only palette: the drawing in
				// src/assets carries class hooks and no colour of its own.
				"./src/styles/brand.css",
				"./src/styles/a11y.css",
			],
			// Expressive Code's base styles go out as their own stylesheet. Inline
			// they no longer arrive at all: since Astro 7.3 renders Markdown with
			// Sätteri, the first code block carried them as a literal
			// `<style set:html="…">` attribute, an empty style element to the
			// browser, so the copy button lost its position and its glyph. CSP
			// allows the extra request ('self').
			expressiveCode: {
				emitExternalStylesheet: true,
			},
			components: {
				Header: "./src/components/overrides/Header.astro",
				Footer: "./src/components/overrides/Footer.astro",
				Head: "./src/components/overrides/Head.astro",
				// Replaces the `logo:` <img> pair Starlight used to emit: the mark
				// is inlined so brand.css can paint it from --rb-*, and the
				// wordmark beside it is live type on the same baseline.
				SiteTitle: "./src/components/overrides/SiteTitle.astro",
				// Wraps Starlight's sidebar to scroll the current entry into view.
				Sidebar: "./src/components/overrides/Sidebar.astro",
				// Replaces Starlight's prev/next cards so each names its group.
				// The sidebar tree below is deliberately NOT relabelled to do
				// this: "Overview" is unambiguous where it renders, under a
				// group header that already says Configuration or Architecture.
				// It is the pagination card that drops that context, so the card
				// is where it is put back.
				Pagination: "./src/components/overrides/Pagination.astro",
			},
			head: [
				{
					tag: "meta",
					attrs: { property: "og:image:width", content: "1200" },
				},
				{
					tag: "meta",
					attrs: { property: "og:image:height", content: "630" },
				},
				{
					tag: "meta",
					attrs: { property: "og:type", content: "website" },
				},
				{
					tag: "meta",
					attrs: {
						property: "og:site_name",
						content: "cs-routeros-bouncer",
					},
				},
				{
					tag: "meta",
					attrs: {
						name: "twitter:card",
						content: "summary_large_image",
					},
				},
				// Two, not one: `theme-color` paints the browser chrome, and a
				// single dark value handed a light-theme reader a dark address
				// bar above a white page. Both come from the palette rather than
				// a literal, which is how the previous one stayed `#0e1316`
				// through a full change of accent without anyone noticing.
				{
					tag: "meta",
					attrs: {
						name: "theme-color",
						media: "(prefers-color-scheme: light)",
						content: PALETTES.light.page,
					},
				},
				{
					tag: "meta",
					attrs: {
						name: "theme-color",
						media: "(prefers-color-scheme: dark)",
						content: PALETTES.dark.page,
					},
				},
				{
					tag: "meta",
					attrs: {
						name: "msvalidate.01",
						content: "7574EB3B44624C239F14920DBC34EE25",
					},
				},
				{
					tag: "meta",
					attrs: {
						name: "google-site-verification",
						content: "4Hx_PJ1seU_BgKfWpo_FA7_Hkh7GeYVNrvnvzqCjF0Q",
					},
				},
				{
					// This is a baseline policy, not strong XSS mitigation: it still
					// allows 'unsafe-inline' for script-src/style-src because this page
					// ships literal inline <script type="application/ld+json"> blocks
					// (with per-page dynamic content, so build-time hashes won't match)
					// and Starlight's scoped inline styles; a static GitHub Pages site
					// can't mint per-request nonces either. Its value is narrowing
					// default-src/connect-src/base-uri/form-action to 'self', not
					// blocking inline script execution.
					tag: "meta",
					attrs: {
						"http-equiv": "Content-Security-Policy",
						// script-src needs 'wasm-unsafe-eval' (and 'unsafe-eval' as a
						// fallback for browsers that don't yet support the narrower
						// directive, e.g. Safari) because Starlight's Pagefind search
						// runs its index as WebAssembly (see
						// https://pagefind.app/docs/hosting/#content-security-policy).
						content:
							"default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' 'unsafe-eval'; connect-src 'self'; base-uri 'self'; form-action 'self'",
					},
				},
				{
					tag: "link",
					attrs: {
						rel: "manifest",
						href: "/cs-routeros-bouncer/manifest.json",
					},
				},
				// Starlight's `favicon` option above only emits one SVG <link>.
				// Add fallbacks for browsers/crawlers with weak or no SVG favicon
				// support (older Safari, Google's SERP favicon fetcher, RSS
				// readers) and for the home-screen/bookmark icon on iOS.
				{
					tag: "link",
					attrs: {
						rel: "icon",
						type: "image/png",
						sizes: "32x32",
						href: "/cs-routeros-bouncer/favicon-32x32.png",
					},
				},
				{
					// `sizes: "any"` on a raster .ico looks wrong at a glance, but
					// it's deliberate: Starlight's own SVG <link> (emitted by the
					// `favicon` option above) is appended after this whole `head`
					// array, i.e. last in document order. Some Chromium versions
					// otherwise prefer an earlier .ico with an exact/declared size
					// over a later SVG; marking it "any" makes it the least-specific
					// candidate so the SVG (which browsers that support it always
					// prefer) wins. This is the same technique documented in
					// https://evilmartians.com/chronicles/how-to-favicon-in-2021-six-files-that-fit-most-needs.
					tag: "link",
					attrs: {
						rel: "icon",
						href: "/cs-routeros-bouncer/favicon.ico",
						sizes: "any",
					},
				},
				{
					tag: "link",
					attrs: {
						rel: "apple-touch-icon",
						href: "/cs-routeros-bouncer/apple-touch-icon.png",
					},
				},
				{
					tag: "link",
					attrs: { rel: "me", href: "https://github.com/jmrplens" },
				},
				{
					tag: "link",
					attrs: { rel: "me", href: "https://linkedin.com/in/jmrplens" },
				},
				{
					tag: "link",
					attrs: { rel: "me", href: "https://mstdn.jmrp.io/@jmrplens" },
				},
				{
					tag: "link",
					attrs: {
						rel: "me",
						href: "https://scholar.google.com/citations?user=9b0kPaUAAAAJ",
					},
				},
				{
					tag: "link",
					attrs: {
						rel: "me",
						href: "https://matrix.to/#/@jmrplens:matrix.jmrp.io",
					},
				},
				{
					tag: "link",
					attrs: {
						rel: "me",
						href: "https://keyoxide.org/0A993B268654DBBA52B7E8D3FCF653391E2C91FC",
					},
				},
				{
					tag: "link",
					attrs: { rel: "me", href: "https://jmrp.io" },
				},
				{
					tag: "link",
					attrs: {
						rel: "pgpkey",
						type: "application/pgp-keys",
						href: "https://keys.openpgp.org/vks/v1/by-fingerprint/0A993B268654DBBA52B7E8D3FCF653391E2C91FC",
					},
				},
				{
					tag: "script",
					content: `(() => {
	const syncMermaidPictures = () => {
		const isDark = document.documentElement.dataset.theme === "dark";
		document
			.querySelectorAll('picture source[id^="mermaid-dark-"]')
			.forEach((source) => {
				source.setAttribute("media", isDark ? "all" : "not all");
			});
	};

	new MutationObserver(syncMermaidPictures).observe(document.documentElement, {
		attributes: true,
		attributeFilter: ["data-theme"],
	});

	if (document.readyState === "loading") {
		document.addEventListener("DOMContentLoaded", syncMermaidPictures, {
			once: true,
		});
	} else {
		syncMermaidPictures();
	}
})();`,
				},
				{
					tag: "script",
					attrs: { type: "application/ld+json" },
					content: JSON.stringify({
						"@context": "https://schema.org",
						"@graph": [
							// The canonical Person entity, fetched at build time (see the
							// "Canonical identity" block above). Spliced verbatim so this document
							// and jmrp.io describe the same node with the same values, instead of
							// two hand-maintained copies that drift.
							personNode,
							{
								"@type": "WebSite",
								"@id": "https://docs.jmrp.io/cs-routeros-bouncer/#website",
								name: "cs-routeros-bouncer",
								url: "https://docs.jmrp.io/cs-routeros-bouncer/",
								description:
									"CrowdSec bouncer for MikroTik RouterOS: automatic firewall management via the RouterOS API",
								inLanguage: ["en", "es"],
								image: {
									"@type": "ImageObject",
									url: "https://docs.jmrp.io/cs-routeros-bouncer/og-image.png",
									width: 1200,
									height: 630,
								},
								publisher: { "@id": "https://jmrp.io/#person" },
								about: {
									"@id":
										"https://github.com/jmrplens/cs-routeros-bouncer#software",
								},
								speakable: {
									"@type": "SpeakableSpecification",
									cssSelector: [".hero .tagline", "#how-it-works"],
								},
							},
							{
								"@type": "SoftwareApplication",
								"@id":
									"https://github.com/jmrplens/cs-routeros-bouncer#software",
								name: "cs-routeros-bouncer",
								applicationCategory: "SecurityApplication",
								// Every operating system a release ships binaries for, read from the
								// `goos` list in .goreleaser.yaml: "Linux, macOS, Windows, FreeBSD".
								// The container image is a Linux image and the `setup` installer needs
								// systemd; the installation page says how to run the binary elsewhere.
								operatingSystem:
									releasePlatforms.operatingSystemNames.join(", "),
								softwareVersion: latestRelease.version,
								dateModified: latestRelease.date,
								url: "https://github.com/jmrplens/cs-routeros-bouncer",
								downloadUrl:
									"https://github.com/jmrplens/cs-routeros-bouncer/releases",
								image: {
									"@type": "ImageObject",
									url: "https://docs.jmrp.io/cs-routeros-bouncer/og-image.png",
									width: 1200,
									height: 630,
								},
								screenshot: {
									"@type": "ImageObject",
									url: "https://docs.jmrp.io/cs-routeros-bouncer/grafana-dashboard.png",
									width: 1600,
									height: 4633,
									caption:
										"Grafana dashboard shipped with cs-routeros-bouncer showing active decisions, firewall traffic, and RouterOS system metrics",
								},
								softwareHelp: {
									"@type": "CreativeWork",
									url: "https://docs.jmrp.io/cs-routeros-bouncer/",
								},
								softwareRequirements:
									"CrowdSec 1.5+ with the Local API (LAPI) reachable from the bouncer host; MikroTik RouterOS 7.x with the API service enabled",
								license: "https://opensource.org/license/MIT",
								isAccessibleForFree: true,
								keywords:
									"CrowdSec, bouncer, MikroTik, RouterOS, firewall, network security, Go",
								description:
									"CrowdSec bouncer for MikroTik RouterOS: automatic firewall management via the RouterOS API",
								offers: { "@type": "Offer", price: 0, priceCurrency: "USD" },
								author: { "@id": "https://jmrp.io/#person" },
								// Same three agents jmrp.io/projects/ emits for this @id, so the merged
								// node states one consistent set instead of a partial one per document.
								creator: { "@id": "https://jmrp.io/#person" },
								maintainer: { "@id": "https://jmrp.io/#person" },
								sameAs: [
									"https://app.crowdsec.net/hub/author/jmrplens/remediation-components/cs-routeros-bouncer",
								],
							},
							{
								"@type": "SoftwareSourceCode",
								"@id":
									"https://github.com/jmrplens/cs-routeros-bouncer#source-code",
								name: "cs-routeros-bouncer source code",
								codeRepository:
									"https://github.com/jmrplens/cs-routeros-bouncer",
								programmingLanguage: "Go",
								// No `runtimePlatform`. schema.org defines it as "runtime platform or
								// script interpreter dependencies (example: Java v1, Python 2.3, .NET
								// Framework 3.0)", and the binary is built with CGO_ENABLED=0: it needs
								// no runtime and no interpreter. The operating systems it runs on are
								// `operatingSystem` on the `#software` node this code is part of.
								license: "https://opensource.org/license/MIT",
								isPartOf: {
									"@id":
										"https://github.com/jmrplens/cs-routeros-bouncer#software",
								},
								author: { "@id": "https://jmrp.io/#person" },
								// Same three agents jmrp.io/projects/ emits for this @id, so the merged
								// node states one consistent set instead of a partial one per document.
								creator: { "@id": "https://jmrp.io/#person" },
								maintainer: { "@id": "https://jmrp.io/#person" },
							},
						],
					}),
				},
			],
			sidebar: [
				{
					label: "Getting Started",
					translations: { es: "Primeros pasos" },
					items: [
						{
							label: "Quick Start",
							translations: { es: "Inicio rápido" },
							slug: "getting-started/quickstart",
							badge: {
								text: { en: "Start here", es: "Empieza aquí" },
								variant: "tip",
							},
						},
						{
							label: "Installation",
							translations: { es: "Instalación" },
							slug: "getting-started/installation",
						},
						{
							label: "Inside RouterOS",
							translations: { es: "Dentro de RouterOS" },
							slug: "getting-started/routeros-container",
						},
						{
							label: "CLI Reference",
							translations: { es: "Referencia CLI" },
							slug: "getting-started/cli-reference",
						},
						{
							label: "Router Setup",
							translations: { es: "Configuración del router" },
							slug: "getting-started/router-setup",
						},
					],
				},
				{
					label: "Configuration",
					translations: { es: "Configuración" },
					items: [
						{
							label: "Overview",
							translations: { es: "Visión general" },
							slug: "configuration",
						},
						{ label: "MikroTik", slug: "configuration/mikrotik" },
						{ label: "CrowdSec", slug: "configuration/crowdsec" },
						{
							label: "CAPI Blocklists",
							translations: { es: "Listas de bloqueo CAPI" },
							slug: "configuration/capi-blocklists",
						},
						{ label: "Firewall", slug: "configuration/firewall" },
						{
							label: "Logging & Metrics",
							translations: { es: "Logs y métricas" },
							slug: "configuration/logging-metrics",
						},
						{
							label: "Performance Tuning",
							translations: { es: "Ajuste de rendimiento" },
							slug: "configuration/performance-tuning",
						},
						{
							label: "Examples",
							translations: { es: "Ejemplos" },
							slug: "configuration/examples",
						},
					],
				},
				{
					label: "Architecture",
					translations: { es: "Arquitectura" },
					badge: {
						text: { en: "Deep dive", es: "En profundidad" },
						variant: "note",
					},
					items: [
						{
							label: "Overview",
							translations: { es: "Visión general" },
							slug: "architecture",
						},
						{
							label: "Decision Processing",
							translations: { es: "Procesamiento de decisiones" },
							slug: "architecture/decisions",
						},
						{
							label: "Firewall Rules",
							translations: { es: "Reglas de firewall" },
							slug: "architecture/firewall-rules",
						},
						{
							label: "Reconciliation",
							translations: { es: "Reconciliación" },
							slug: "architecture/reconciliation",
						},
					],
				},
				{
					label: "Monitoring",
					translations: { es: "Monitorización" },
					items: [
						{
							label: "Prometheus Metrics",
							translations: { es: "Métricas de Prometheus" },
							slug: "monitoring/prometheus",
						},
						{
							label: "Grafana Dashboard",
							translations: { es: "Dashboard de Grafana" },
							slug: "monitoring/grafana",
						},
						{
							label: "Health Endpoint",
							translations: { es: "Endpoint de salud" },
							slug: "monitoring/health",
						},
					],
				},
				{
					label: "Development",
					translations: { es: "Desarrollo" },
					items: [
						{
							label: "Building & Testing",
							translations: { es: "Compilación y pruebas" },
							slug: "development/building",
						},
						{
							label: "Testing Guide",
							translations: { es: "Guía de pruebas" },
							slug: "development/testing-guide",
						},
						{
							label: "Benchmarking",
							slug: "development/benchmarking",
						},
						{
							label: "Project Structure",
							translations: { es: "Estructura del proyecto" },
							slug: "development/structure",
						},
						{
							label: "Contributing",
							translations: { es: "Contribuir" },
							slug: "development/contributing",
						},
						{
							label: "Security",
							translations: { es: "Seguridad" },
							slug: "development/security",
							badge: {
								text: { en: "Policy", es: "Política" },
								variant: "caution",
							},
						},
					],
				},
				{
					label: "Troubleshooting",
					translations: { es: "Solución de problemas" },
					slug: "troubleshooting",
				},
				{
					label: "About",
					translations: { es: "Acerca de" },
					slug: "about",
				},
			],
		}),
	],
});
