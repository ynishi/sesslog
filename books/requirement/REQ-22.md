---
id: "01a26f3f-4915-7500-b8ba-a7e837234f62"
key: "REQ-22"
grounds: ["F-22"]
title: "An image of the service alone, a deployment file for one platform with placeholders, a health route that needs no key and reads nothing, recipes that build once, migrate with the owner role and deploy, a documented first deployment, and an image built in CI"
---
The service can be deployed from the repository by a person who follows its documentation, without a change of the binary's defaults.

- **An image.** A `Dockerfile` and its ignore file build the service's binary alone (not the command and its SQLite build) into a small image with a CA bundle, run as a user that is not root.
- **A deployment file** for one platform that terminates TLS in front of the service, with the listen address on every interface, a machine whose memory fits the memory of bodies, and a check of the service's health. No secret, real host name, real database URL or real app name is in the repository; the file names placeholders.
- **A health route** that needs no key, answers from the process alone, and says nothing of the store, a vault or a key; it is outside the rate of a key, the audit events and the last use. Whether it also checks the database is decided and stated.
- **Recipes.** One builds the image and starts its binary; one migrates with the owner role; one runs the grants script; one deploys. The migration is never run by `serve` and never with the runtime role's credential on the service's machines. What is migrated is what is deployed. REQ-32 amends this: the migration and the grants are run with the owner's role by a job on the platform, from the image being deployed, which the deploy recipe starts and waits for; no recipe runs them on the operator's machine.
- **Documentation.** The crate doc's Deployment section gains a walk-through of a first deployment (the database and its two roles, the grants script, the migration, the secrets, the first key), the case of a provider's URL, the order of an upgrade, and what a deployment on the platform must know (the memory, the drain on stop, limits per process).
- **Verification.** The image builds in CI. A test shows the health route. The deployment itself is checked once by a person against a real host, and recorded in a verification; that run may follow this change.
