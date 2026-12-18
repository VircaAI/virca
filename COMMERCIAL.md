# Licensing and commercial use

VIRCA is dual licensed. Whatap Global Inc. offers the same code under two licenses. Whatap Global Inc. owns the code its team wrote and receives, through the Contributor License Agreement, the rights it needs to relicense every outside contribution (see [`CONTRIBUTING.md`](CONTRIBUTING.md)):

1. **GNU Affero General Public License v3.0 only (AGPL-3.0-only)**, the open source license in [`LICENSE`](LICENSE).
2. **A commercial license** under a separate written agreement with Whatap Global Inc.

Everything in [`library/`](library/) (`base.yaml`, add-ons, adapters, function files, ActionBooks, ActionPages and prompts) uses **Apache-2.0** instead.

## What you can do without a contract

| Use | Allowed under AGPL? | Notes |
|---|---|---|
| Run vserv and vgent unmodified, for any purpose, in any organization | Yes | Free of charge. No contract needed. Running an unmodified version, even as a network service, carries no source obligation. Giving copies to others is distribution (see *AGPL obligations* below). |
| Modify vserv or vgent and run the modified version inside your organization | Yes | See *Internal use* below. You do not have to publish your changes to the general public. If anyone, inside or outside your organization, can interact with your modified version remotely over a network, AGPL section 13 requires it to offer those users its Corresponding Source. |
| Write your own functions, ActionBooks and ActionFlows | Yes | They are yours. Registering or deploying them on vserv does not oblige you to publish them. |
| Use, share or sell anything in `library/` | Yes | Apache-2.0. |

### Internal use

Whatap Global Inc. treats the following as internal use:

- an organization's employees use a modified vserv or vgent for that organization's own operations;
- contractors or agency staff do the same while working exclusively for that organization, under its direction and control. If you give them copies, AGPL section 2 also requires terms that prohibit them from making copies outside their work for you.

Internal use needs no contract and no publication of changes to the general public. Section 13 itself does not distinguish internal from external users: if your modified version can be reached over a network, it must prominently offer the people who interact with it, including your own staff and contractors, the Corresponding Source of that version at no charge, for example through a link to an internal repository.

This is how Whatap Global Inc. reads the AGPL for internal use. It is not legal advice, and the license text in [`LICENSE`](LICENSE) governs, in particular sections 2, 6 and 13.

It stops being internal use once you offer the software to people outside your organization, such as customers or other companies. From then on it is distribution or a network service open to them, and the AGPL obligations below apply.

## When you need a commercial license

You need a commercial license to sell VIRCA, or to provide it to others, **without** meeting the AGPL obligations. There are three agreement types:

| Agreement | Covers |
|---|---|
| **OEM** | Embedding vserv or vgent, modified or not, in your own product, appliance or software, and distributing or selling it. |
| **Hosting** | Running vserv for other organizations as a service, such as SaaS, a managed service or MSP operations. |
| **Resale** | Selling VIRCA, modified or not, as a licensed product or package. |

### AGPL obligations

The AGPL lets you do any of these if you meet its terms. Which obligation applies depends on what you do:

- **Distributing binaries or other object code, modified or not (section 6).** Give every recipient the Corresponding Source of the version you distribute, including your modifications, under the AGPL, in one of the ways section 6 allows. For an online download (section 6(d)), offer the Corresponding Source from the same place at no extra charge, or from another server if you state clearly next to the binaries where it is. A written offer (section 6(b)) applies to object code shipped in a physical product and has conditions of its own.
- **Distributing source code (sections 4 and 5).** Keep the license and copyright notices intact, and mark a modified version as changed by you, with a relevant date.
- **Letting users interact with a modified version over a network (section 13).** Prominently offer every user who interacts with it remotely the Corresponding Source of your version at no charge, from a network server. Hosting an unmodified version does not trigger section 13.

A commercial license removes these source obligations. Price and scope are agreed per contract.

**Contact:** [ask@virca.ai](mailto:ask@virca.ai) · https://virca.ai

## Summary

| | Without contract (AGPL) | With commercial license |
|---|---|---|
| Internal use, including modified versions | Free; a modified version reachable over a network must offer its source to its users (section 13) | — |
| Offer to customers or other companies (OEM, hosting, resale) | Allowed if you meet the AGPL source obligations: Corresponding Source for every recipient of a binary copy (section 6) and, for a modified version, an offer to every remote network user (section 13) | Allowed with no source obligation |
| Your own functions, ActionBooks and ActionFlows, and everything in `library/` | Free (yours, or Apache-2.0 in `library/`) | Free |

This page explains our licensing policy. It does not replace the license texts. If this page and a license text differ, the license text governs.
