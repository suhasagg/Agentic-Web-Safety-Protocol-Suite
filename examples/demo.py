"""Run a purchase without making a network call or moving money."""
import tempfile
import time

from awsp.cli import verify_history
from awsp.engine import Engine, parse
from awsp.errors import Denied
from awsp.models import Revoke
from awsp.sdk import Client, dispatch, prepare
from awsp.storage import Store
from awsp.wire import approval_for, encode
from .environment import Scenario, environment, uid


def main():
    keys, policy = environment(int(time.time()))
    scenario = Scenario(keys, policy, uid())
    with tempfile.TemporaryDirectory() as directory:
        service = Engine(policy, Store(directory+"/state.db"), keys["service"])

        def client(role):
            return Client(policy.audience, keys[role], keys["service"].public_key(),
                          lambda raw: encode(service.process(parse(raw))), service.policy_hash)

        client("operator").issue(scenario.trust())
        client("alice").issue(scenario.grant())
        route = next(r for r in policy.routes if r.id == "checkout")
        cart = {"sku": "shoe-42", "quantity": 1}
        proposal = scenario.proposal(data=cart)
        delivery, evidence = prepare(route, proposal, cart, "human")
        print("Review", delivery.origin, delivery.path, delivery.body.decode())
        # Only this example simulates the user's independent confirmation.
        approval = scenario.signed("alice", approval_for(proposal, evidence))
        deliveries = []
        edge = client("edge")
        dispatch(edge, route, proposal, cart, "human", approval, deliveries.append)
        print("Allowed deliveries", len(deliveries))
        try:
            dispatch(edge, route, proposal, cart, "human", approval, deliveries.append)
        except Denied as exc:
            print("Second attempt denied", exc.code)
        client("alice").issue(Revoke(kind="revoke", target="grant", identifier=scenario.grant_id))
        try:
            edge.issue(scenario.execute(scenario.proposal("catalog")))
        except Denied as exc:
            print("After revocation", exc.code)
        print("Verified audit checkpoint", verify_history(service.store, keys["service"].public_key()))


if __name__ == "__main__":
    main()
