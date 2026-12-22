const RELEASE = "2026.12.21.2";
const SITE = "DiamondBot";
const INTEGRATION = "shared-ui-only";

export async function onRequestGet() {
  return Response.json({
    site: SITE,
    siteRelease: RELEASE,
    sharedDiamondChatRelease: RELEASE,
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
