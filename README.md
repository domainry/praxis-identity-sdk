# Praxis Identity SDK

`praxis-identity-sdk` contains the versioned consumer contracts for Praxis service and Runtime identities.
It is a library only: it does not start the Identity service, own tenant data, issue credentials, or choose authorization policy.

Packages:

- `serviceidentity`: exact-audience service-principal clients, verification, and HTTP middleware;
- `runtimeidentity`: DPoP-bound Runtime-principal verification and HTTP middleware;
- `securefile`: bounded, no-follow reads for private keys and public trust bundles.

The SDK fails closed on malformed or ambiguous authentication material and never logs token or file contents.
Services consume released versions of this module; local `replace`, vendoring, and copied source are not supported.
