---
title: Introduction
category: 1. Introduction
order: 1
---

## Overview of BDI

The [Basic Data Infrastructure (BDI)](https://bdinetwork.org/) is a framework that enables services to allow unknown clients to access their APIs if these clients are known to, authenticated by, and authorized by other BDI services. This allows networks of organizations, such as those in the logistics sector, to share data securely and efficiently without the need for an overarching organization to coordinate it all. BDI allows loose coupling of services, using standards where possible, but without requiring them. Even within this loose structure, BDI allows for secure and efficient access to APIs.

## Architecture reference

The full width of the Basic Data Infrastructure framework is described in [the BDI architecture reference site](https://bdi.gitbook.io/public). This developer portal focuses on the currently available components and API specifications.

> **Scope note:** This portal documents the **policy-based variant** of the BDI architecture; real-time, policy-driven authorization where access is evaluated when an action is requested (via the Authorization Register and Delegation Evidence, using XACML-style policies), rather than predefined access granted in advance through roles or scopes. The BDI treats these as complementary patterns, not mutually exclusive; see [Authorization Models](https://bdi.gitbook.io/bdi-public-documentation/readme/trust-kit/authorisation-oauth-2.0-ar-dm-+-xacml-policies/authorization-models) in the Reference Architecture.

## Key Concepts and Components

The core services in a BDI architecture are the Data Consumer, the Data Service Provider, the Association Register, and the Authorization Register.

### Data Owner

The Data Owner is the legal entity entitled to have control over data and access to data, and controls decisions on Data Sovereignty and Trust Sovereignty. It is responsible for authorization policies kept in an Authorization Register.

### Data Service Provider

The Data Service Provider acts on behalf of the Data Owner and exposes an API that is accessible to authenticated and authorized clients. Only the authentication and authorization are standardized - BDI does not mandate any standards for the API itself. Some standards are recommended (Open Trip Model), but the API may provide any kind of data in any format, whether that's JSON, XML, CSV or a custom binary format.

### Data Consumer

The Data Consumer is able to request authentication and authorization via the BDI services, and must then call the API of the Data Service Provider. Since no mandatory standards for data exchange exist, it is the responsibility of the Data Consumer to know how to interact with the Data Service Provider and to parse its data format.

### Association Register

The Association Register is a register of all known participants in the system. There is no single global system; instead, there are many BDI compatible systems, and therefore many Association Registers. For every participant, an Association Register stores its ID, current compliance status, legal agreements, etc. It also has a list of Authorization Registers for each participant. The purpose of Association Registers is to provide up-to-date information about all participants.

### Authorization Register

The Authorization Register acts as an information point on authorizations to data belonging to a Data Owner. The register can follow any logic required by the Data Owner (role-based, permission-based, etc.). A Data Consumer can give it a request for what resource they would like to access, via what API call, and in what way (read, create, update), and it will give out a digital permission slip, if the Data Consumer indeed has access to that resource. This permission slip, known as "delegation evidence", can then be passed to the Data Service Provider. The Data Service Provider can use the Delegation Evidence in its authorization logic.

### Identity Provider

Within a association identity is provided either by a OpenID Connect Identity Provider, or by using certificates.

## Developer's Role in BDI

The main way in which developers participate in BDI is by writing Data Consumers and Data Service Providers. It is important to understand the role and purpose of all components involved, in order to maintain the security of the services. The largest part of working in a BDI architecture is managing credentials, calling the Association Register and Authorization Register services, and checking the output of these services. Skipping steps, such as not verifying the signature of a JSON Web Token, will compromise the security of the service you are implementing.

## Technical Overview

BDI-compliant HTTP services provide access using *Bearer Tokens* through standard [OIDC Connect](https://openid.net/developers/how-connect-works/) with the *client credentials grant*, or a certificate-based approach using a [`/connect/token`](https://dev.ishare.eu/all-roles-common-endpoints/access-token-m2m-1) endpoint.  When using certificates, eIDAS-based credentials are preferred; a [`/trusted_list`](https://dev.ishare.eu/ishare-satellite-role/trusted-list) endpoint is provided which lists all Certificate Authorities that are trusted within the association.  Services using a non-HTTP protocol can bridge to HTTP for authentication and authorization, see [Writing a service](writing-a-service.md#non-http-services).  The Association Register has a [`/parties`](https://dev.ishare.eu/ishare-satellite-role/single-party) endpoint which is used to retrieve information about specific participants.

The Authorization Register has a [`/delegation`](https://dev.ishare.eu/authorisation-registry-role/delegation-endpoint) endpoint which you can use to obtain a Delegation Evidence JWT.
The Data Service Provider may have any number of API calls, which are accessible with authentication in the form of a Bearer Token, and authorization in the form of Delegation Evidence.
