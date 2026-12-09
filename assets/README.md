# Brand assets

The mark is an ant's face, `` `o' ``: a white ring for the head and two
orange antennae. Ant Security uses it as is; oauthz adds a keyhole inside
the head.

| File | Use |
|---|---|
| `icon.svg`, `icon-512.png` | the oauthz mark on its own: avatars, favicons, app icons |
| `logo.svg`, `logo.png` | oauthz mark and wordmark, for light backgrounds |
| `logo-dark.svg`, `logo-dark.png` | oauthz mark and wordmark, for dark backgrounds |
| `ant-security/icon.svg`, `ant-security/icon-512.png` | the Ant Security mark |
| `ant-security/logo.svg`, `ant-security/logo.png` | Ant Security mark and wordmark, light backgrounds |
| `ant-security/logo-dark.svg`, `ant-security/logo-dark.png` | Ant Security mark and wordmark, dark backgrounds |

Colours: background `#292524` to `#0C0A09`; head white; antennae, keyhole
and the `z` of oauthz amber `#F59E0B`. Wordmark text is `#1C1917` on light
backgrounds and `#FAFAF9` on dark ones; "security" is `#A8A29E` on both.

The antennae are as thick as the head's ring. The wordmarks are drawn as
strokes, so they need no font. The PNGs are rendered from the SVGs;
re-export them after changing one.

The logos and marks are not covered by the repository's Elastic License
2.0: they are under the
[Ant Security brand licence](https://github.com/antsecco/brand/blob/main/LICENSE)
(see [LICENSE](LICENSE)).

The hosted UI carries its own copies of the oauthz mark:
`ui/public/favicon.svg` and the inline `Mark` in
`ui/src/components/Brand.tsx`. Update them with `icon.svg`.
