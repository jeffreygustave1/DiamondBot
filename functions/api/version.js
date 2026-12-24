const RELEASE = "2026.12.21.3";
const SITE = "DiamondBot";
const INTEGRATION = "shared-engine";

export async function onRequestGet() {
  let central = null;
  try {
    const response = await fetch("https://diamondchat.pages.dev/api/version", {cache: "no-store", signal: AbortSignal.timeout(5000)});
    if (response.ok) central = await response.json();
  } catch {}
  const installed = INTEGRATION === "shared-engine";
  const engineVersion = installed ? central?.engineVersion || "unavailable" : null;
  return Response.json({
    site: SITE,
    siteRelease: RELEASE,
    sharedDiamondChatRelease: engineVersion,
    engineVersion,
    sharedUiRelease: central?.sharedUiRelease || "unavailable",
    sharedUiVersionURL: "https://diamondchat.pages.dev/api/version",
    modePolicy: installed ? central?.modePolicy || null : null,
    sharedModeCatalog: installed ? central?.modes || [] : [],
    selectableResponseModes: false,
    assistantIntegration: INTEGRATION,
    canonicalDiamondChatLogo: "https://diamondchat.pages.dev/api/brand-logo",
    versionEndpoint: "/api/version"
  }, {
    headers: {
      "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
      "CDN-Cache-Control": "no-store",
      "Cloudflare-CDN-Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Content-Type": "application/json; charset=utf-8"
    }
  });
}
