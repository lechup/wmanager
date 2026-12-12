// The page that goes on (SSO's sign-in: to the provider, or into the panel): its link followed at once. A script of
// the panel's own (its CSP takes no inline one); without it, the person follows the link.
const go = document.getElementById("go");
if (go) {
  location.replace(go.href);
}
