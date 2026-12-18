---
title: Writing a client
category: 6. Writing a client
order: 1
---

What is needed to write a client?

A client will need to make a series of HTTP calls. They might need a digital identity credential and/or a certificate.

They will need the following information:

- The URL and ID of the Association Register
- A way to obtain *Bearer Tokens*
- Knowledge of the API of the resource you want to access and the ability to create a resource request

If you have all that, then you're ready to make the calls.

In total, you'll need to make 6 calls: two for the Association Register, two for the Authorization Register, and two for the Data Service Provider.  The first call to a Register / Provider retrieves a *Bearer token* which, depending on the architecture of the association, is supplied by an *OpenID Provider* (OP) or the `connect/token`-endpoint for a certificate-based setup.

The first call for each entity is always a request for a token with the entity as *audience*, either from an OP or a token-endpoint for the certificate-based approach.  For the token-endpoint, you'll pass in a client assertion, which is a JWT token, containing your own ID, the ID of the target (audience), the certificate chain, and you'll sign it with your private key. In return, you'll get a token which you can use for the second call to the service.

The second call to the Association Register will fetch information about the parties that you're interested in, including name, ID, status (whether they're active), the URL, and also a list of Authorization Registers with similar information. You should pass in your token and the ID of the resource you're interested in.

After you've received the party information, it's time to talk to the second entity, the Authorization Register. You can extract its ID and URL from the party data object. First, you'll request a token, but now with the Authorization Register as its audience. With the token, you can now call the Register to request the *Delegation Evidence*, but you'll also need to pass in the delegation mask, which is a description in JSON format of the permissions you'll need to make the resource request. You'll receive a delegation evidence JWT object in return, which contains a JSON object.

Finally, it's time to address the Data Service Provider. First, request a token with the ID of the Data Service Provider as its audience, which was included in the party information, then use that token and the delegation evidence in the HTTP header to make the actual resource request. This will allow you to do the actual request that you intended, with the Data Service Provider knowing that you were authenticated and authorized for that request, but without them knowing who you are.
