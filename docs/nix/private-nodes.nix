# Import in each user's Home Manager configuration on the shared Linux host.
# Replace the local usernames, node labels, broker DNS name and broker pin.
{ config, ... }:
let
  hostnames = {
    alice = "opb-alice";
    bob = "opb-bob";
  };
in
{
  xdg.configFile."op-broker/opb.yaml".text = ''
    current_context: demo
    contexts:
      demo:
        server: https://op-broker.example.ts.net:8443
        broker: node:nBroker
        account: work
        tsnet:
          hostname: ${hostnames.${config.home.username}}
  '';
}
