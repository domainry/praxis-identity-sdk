# Praxis Identity SDK

`praxis-identity-sdk` contains the versioned consumer contracts for Praxis service and Runtime identities.
It is a library only: it does not start the Identity service, own tenant data, issue credentials, or choose authorization policy.

Packages:

- `delegatedaccess`: strict verification for short-lived tokens that preserve a Human subject and a Service actor while binding one Tenant/User/Workspace/Audience/Resource/Action/Purpose tuple;
- `serviceidentity`: exact-audience service-principal clients, verification, and HTTP middleware;
- `runtimeidentity`: DPoP-bound Runtime-principal verification and HTTP middleware;
- `securefile`: bounded, no-follow reads for private keys and public trust bundles.

`delegatedaccess` verifies the signed Human subject, executing Service Account, and exact Workspace scope. Consumers must recheck the active delegation and both authorization revisions with Identity and resolve the Workspace against its current Tenant/User before allowing an operation.

The SDK fails closed on malformed or ambiguous authentication material and never logs token, delegated principal, or file contents.
Services consume released versions of this module; local `replace`, vendoring, and copied source are not supported.
