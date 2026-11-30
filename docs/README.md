# Publishing articles

These Markdown articles are ready to copy into the corresponding publishing editors. Saving them here does not publish them to dev.to or LinkedIn.

| Article | Audience | Content |
| --- | --- | --- |
| [Five-part dev.to series](devto/README.md) | Developers and identity engineers | Individual articles with YAML front matter covering identity boundaries, enrollment, registration/authentication, live authorisation, and operating the POC. |
| [LinkedIn article](linkedin-article.md) | Identity architects and technical leaders | A shorter explanation of approval, key custody, permission decisions, and revocation. |

Both articles focus on the local certificate-backed OAuth provider. The optional PingFederate adapter and its outstanding runtime acceptance requirements are described in [the integration guide](../PINGFEDERATE.md).

Each dev.to installment has a numbered title, `published: true`, description, tags, a shared series name, and `devto_id: null` until its remote ID is assigned. The original `devto-article.md` is now a pointer to the series. No articles have been published by this change.

The Markdown files in this directory are the repository copies to maintain for publication. Private ChatGPT Pages and the ignored `.poc-data` drafts are not automatically synchronised with them.
