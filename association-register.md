---
title: Association Register
category: 4. Components
order: 2
---

The [Association Register](https://bdi.gitbook.io/bdi-public-documentation/readme/trust-kit/association-register-1) is defined as a building block of the BDI Architecture Trust KIT.

The Association Register, unlike the Authorization Register, is a register run by a central authority in an Association. It maintains the set of trusted participants. For each participant, it stores their current compliance status, the time frame during which that status applies, trust level, role, their endpoints, and a list of Authorization Registers that manage access to the participants. It also contains additional information, including legal details such as agreements.

To interact with an Association Register, clients needs a *Bearer Token* for authentication.  This is either a OID token or, for the certificate-based approach, a [Client Assertion](glossary.md#client-assertion). If the token is valid and the client's current compliance status is good, access is granted.

Using the [single party API-call](https://dev.ishare.eu/ishare-satellite-role/single-party), clients may access data of a specific party, specified by their [EORI number](glossary.md#eori-number).  Data Service providers will use this call to authenticate requests from Data Consumers and can use the party info to evaluate the compliance status of the consumer.

Note that Data Consumers do not need to interact with the Association Register directly, though they need to make sure their record is up-to-date with the Association.

## Core Functions of the Association Register

### Compliance Status Management

Compliance Status: Tracks whether a participant meets the required standards and protocols.

Validity Period: Indicates the time frame during which the compliance status is valid. This helps ensure that participants are regularly reviewed and re-validated.

### Participant Endpoints

Stores the endpoint information of each participant, enabling other participants to discover and interact with them directly.

### Authorization Register References

Lists the Authorization Registers associated with each participant. These registers manage detailed access control policies and permissions for data sharing.

### Legal and Contractual Information

The register contains agreements and legal documents that outline the terms of participation and data sharing. This ensures transparency and legal compliance among participants.

### Trust Roots

The BDI framework makes extensive use of public-key cryptography. The Association Register provides a "Trusted List" of Certificate Authorities (Root CAs) that are trusted to provide certificates for registered parties.  For M2M interactions the BDI prefers eIDAS-based credentials (QWAC/QSeal) as the digital identity of legal entities.
