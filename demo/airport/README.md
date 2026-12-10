## Airport Demo

A sample scenario that demonstrates the full OID4VCI → OID4VP flow at an airport.

The passenger's credentials are issued over OID4VCI by this project's vault issuer, which takes the place of
Keycloak in the sibling [nessus-oid4vc](https://github.com/tdiesler/nessus-oid4vc) project's version of this demo.
The passenger holds a Passport credential (the issuer's `natural_person` VC), receives an Airline Ticket credential when booking, and a Boarding Pass
credential at check-in. At check-in and at the boarding gate, the passenger presents their credentials over OID4VP to
a verifier — either this project's Go verifier or the sibling project's Apache Camel verifier — which decides whether
to let them proceed.

![Boarding Gate Flow](./airport-boarding-flow.png)

## Flow

1. **Booking** — Passenger purchases a flight and receives an Airline Ticket VC (flight number, route, departure,
   booking reference)
2. **Check-in** — Passenger presents the Airline Ticket and Passport VCs to the check-in service, which verifies them,
   records a boarding pass in its own database (outside Vault, reached through Vault's database secrets engine), and
   answers with a pre-authorized offer of a Boarding Pass VC (seat, boarding group, gate) issued by the vault issuer
3. **Boarding Gate** — Passenger presents the Passport and Boarding Pass VCs to the boarding gate service, which
   verifies them and decides board/deny: the boarding pass must be the passport holder's, and for this gate
4. **Board** — Passenger enters the plane

## Running

With the services deployed (see [helm/README.md](../../helm/README.md)) and `scripts/vault-setup` done, run the
interactive demo, which walks through each step's `oid4vc` commands against the deployed services and lets each be
edited before it runs:

```
scripts/oid4vc-demo
```

`--reset` first drops the holder's credentials, offers, and sessions from its wallet, keeping its keys.
