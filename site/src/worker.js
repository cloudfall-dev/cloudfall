// cloudfall.tech is the primary site. www.cloudfall.tech and the old
// cloudfall.dev hosts answer with a 301 to the same path and query on it;
// any other host (wrangler dev on localhost) is served as is
const PRIMARY_HOST = "cloudfall.tech";
const REDIRECT_HOSTS = new Set([
  "www.cloudfall.tech",
  "cloudfall.dev",
  "www.cloudfall.dev",
]);

// The home page points agents at the sitemap and the docs with a Link
// header; every other response is passed through untouched
const HOME_PATHS = new Set(["/", "/index.html"]);
const HOME_LINK = [
  '</sitemap.xml>; rel="sitemap"',
  '<https://github.com/cloudfall-dev/cloudfall/blob/main/docs/getting-started.md>; rel="describedby"',
].join(", ");

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (REDIRECT_HOSTS.has(url.hostname)) {
      url.hostname = PRIMARY_HOST;
      return Response.redirect(url.toString(), 301);
    }
    const res = await env.ASSETS.fetch(request);
    if (!HOME_PATHS.has(url.pathname) || !(res.ok || res.status === 304)) {
      return res;
    }
    // Asset responses may carry immutable headers, so set it on a copy
    const withLink = new Response(res.body, res);
    withLink.headers.set("Link", HOME_LINK);
    return withLink;
  },
};
