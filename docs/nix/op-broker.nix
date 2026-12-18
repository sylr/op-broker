# Import into Home Manager on a trusted single-user Linux machine.
# Replace the broker's DNS name and stable node ID together.
{ ... }:
{
  xdg.configFile."op-broker/opb.yaml".text = ''
    current_context: demo
    contexts:
      demo:
        server: http://op-broker.example.ts.net
        broker: node:nBroker
        account: work
  '';
}
