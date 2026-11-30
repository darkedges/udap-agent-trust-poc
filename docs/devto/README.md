# Building Certificate-Backed Agents with OAuth and UDAP

Source code and setup instructions: [darkedges/udap-agent-trust-poc](https://github.com/darkedges/udap-agent-trust-poc).

Five articles follow the POC from identity design to operational testing. Publish in numeric order, using the same `series` value in every article.

1. [Identity and Trust Boundaries](01-identity-and-trust-boundaries.md)
2. [Enrollment and Activation](02-enrollment-and-activation.md)
3. [Signed Registration and Client Authentication](03-registration-and-client-authentication.md)
4. [Live Authorisation and Revocation](04-live-authorisation-and-revocation.md)
5. [Operating and Testing the POC](05-operating-and-testing-the-poc.md)

## Front matter and publishing

Each article includes `title`, `published`, a folded `description`, four comma-separated `tags`, `series`, and `devto_id`. The `published: true` flag declares the intended publication state; writing these files does not publish them.

`devto_id: null` means the article has not been assigned a remote ID. After creating it on dev.to, replace null with the numeric ID returned for that article. Publishing automation must treat null as a create operation and a numeric ID as an update. Never reuse an ID from another project. `devto_id` is local publishing metadata, not a documented dev.to editor field.

DEV groups articles by their shared `series` value. See the [editor guide](https://dev.to/p/editor_guide) and [series guide](https://dev.to/devteam/best-practices-for-writing-on-dev-creating-a-series-2bgj/). This repository currently contains publication-ready source, not an automatic publishing workflow. Select the five numbered files only; do not publish this index as an article.

The articles focus on the local provider. See [the PingFederate integration guide](../../PINGFEDERATE.md) for the optional adapter and its outstanding live acceptance requirements. The [LinkedIn article](../linkedin-article.md) remains a separate publication.
