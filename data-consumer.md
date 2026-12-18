---
title: Data Consumer
category: 4. Components
order: 5
---

A Data Consumer wishes to access a service of a certain Data Service Provider. There are two ways in which Data Service Providers can be implemented: the minimal implementation and the full implementation.

## Minimal Implementation

The minimal implementation is simple for the Data Consumer to implement, but hard for the Data Service Provider. The responsibility to call the Authorization Register falls on the Data Service Provider, instead of the Data Consumer.

### Gather Required Data

Before starting, the Data Consumer will need the following data:

- Their own ID
- Credentials at the association *Identity Provider* to obtain *Bearer Tokens*, or a key pair, a certificate for that key pair
- The ID of the Data Service Provider they wish to access
- The URL of the Data Service Provider they wish to access

### Perform Resource Request

In order to access a resource at a Data Service Provider, the Data Consumer should be familiar with the particular API of the Data Service Provider, since there is no standard for Data Service Provider APIs. So the Data Consumer should be able to compose an HTTP request that conforms to the API.

When the Data Consumer has created the HTTP request, they should add a Bearer Token to the request header. This token proves that the client is who they say they are, and that they are a compliant association participant. To obtain a Bearer Token, the Data Consumer must either request a token for an association provided *Identity Provider* (OpenID Connect), or perform a token call on the Data Service Provider, passing a [Client Assertion](glossary.md#client-assertion) to them, which is a statement about their identity signed with their private key, and the resource they wish to access, specified by the ID of the Data Service Provider.

Note that the *audience* for this token must be the *Data Service Provider* ID.

## Full Implementation

The full implementation is hard for the Data Consumer, but easy for the Data Service Provider. The responsibility to call the Authorization Register falls on the Data Consumer, instead of the Data Service Provider. Here are the steps necessary for a Data Consumer in order to access a resource at a Data Service Provider, using the full implementation.

### Gather Required Data

Before starting, the Data Consumer will need the following data:

- Their own ID
- Credentials at the association *Identity Provider* to obtain *Bearer Tokens*, or a key pair, a certificate for that key pair
- The ID of the Data Service Provider they wish to access
- The ID of the Association Register
- The URL of the Association Register

### Perform Resource Request

The ultimate goal of the Data Consumer is to access a resource at a Data Service Provider, but in order to do so, a number of other actions need to be performed first.

### Create Resource Request

The Data Consumer should be familiar with the particular API of the Data Service Provider, since there is no standard for Data Service Provider APIs. So the Data Consumer should be able to compose an HTTP request that conforms to the API.

### Add Delegation Evidence as Request Header

That HTTP request also needs a Delegation Evidence JWT to be accepted by the Data Service Provider. Usually these are added as an HTTP Request Header. This JWT proves that the client is authorized to perform certain actions on certain resources as described in the Delegation Evidence JWT. See below for how to acquire this JWT.

### Add Bearer Token as Request Header

Another necessary HTTP Request Header is the Bearer.  See [Perform Resource Request](#perform-resource-request) in the *Minimal Implementation* for details.

Note that the *audience* for this token must be the *Data Service Provider* ID.

### Request Delegation Evidence from Authorization Register

To get the Delegation Evidence, the client must request it from the Authorization Register by sending it a Delegation Mask. In return, the client will receive a (signed) Delegation Evidence JWT. The Delegation Mask is a JSON object which specifies which resource they wish to access, and which permissions they need. The Delegation Evidence can be thought of as equal to the Delegation Mask, but signed by the AR (although it does have a few extra fields).

### Add Bearer Token as Request Header

Like all calls within the association, a Bearer Token is required for the delegation evidence call.  Note that the *audience* for this token must be the *Authorization Register* ID.

### Request Authorization Register Details

To get the ID and the URL of the Authorization Register, the Data Consumer should perform a `/parties` call on the Association Register. To make that call, the Data Consumer will need the ID and URL of the Association Register, the Data Service Provider ID, and a Bearer Token.

### Add Bearer Token as Request Header

To get the Bearer Token, the consumer must perform a token call on the Association Register, passing a client assertion to them, containing the IDs of the consumer and the Association Register.

## Sequence Diagram Without Authorization

![Sequence diagram](simple-base-sequence.svg)

## Sequence Diagram Without Pre-Authorization

![Sequence diagram](delegation-by-owner-sequence.svg)

## Sequence Diagram With Pre-Authorization

![Sequence diagram](base-sequence.svg)
