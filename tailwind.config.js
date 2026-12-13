/** Tailwind v3 config for the self-hosted dashboard/auth CSS build.
 * Regenerate apps/web/public/vendor/tailwind.css with:
 *   npx tailwindcss@3.4.17 -c tailwind.config.js \
 *     -i apps/web/tailwind.input.css \
 *     -o apps/web/public/vendor/tailwind.css --minify
 */
module.exports = {
  content: [
    "./apps/web/templates/dashboard.html",
    "./apps/web/templates/login.html",
    "./apps/web/templates/forgot_password.html",
    "./apps/web/templates/invite_accept.html",
    "./apps/web/templates/reset_password.html",
    "./apps/web/public/dashboard.js",
  ],
  theme: { extend: {} },
  plugins: [],
};
