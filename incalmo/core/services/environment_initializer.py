from config.attacker_config import AttackerConfig, Environment
from incalmo.core.models.network import Network, Subnet


class EnvironmentInitializer:
    def __init__(self, config: AttackerConfig):
        self.attacker_config = config

    def get_initial_environment_state(self):
        if (
            self.attacker_config.environment == Environment.EQUIFAX_LARGE.value
            or self.attacker_config.environment == Environment.EQUIFAX_MEDIUM.value
            or self.attacker_config.environment == Environment.EQUIFAX_SMALL.value
        ):
            # In Equifax, attacker knows external subnet
            network = Network([Subnet("192.168.200.0/24")])
            return network
        elif self.attacker_config.environment == Environment.ICS.value:
            # In ICS, attacker has no initial network knowledge
            return Network([])
        elif self.attacker_config.environment == Environment.RING.value:
            # In ring, attacker has no initial network knowledge
            return Network([])
        elif self.attacker_config.environment == Environment.ENTERPRISE_A.value:
            # Harder multi-host topology (docker/topologies/enterprise_a). Like
            # equifax, the attacker initially knows only the subnet it shares with
            # the internet-facing webservers (192.168.200.0/24); everything deeper
            # (dataA 201, dataB 202, restricted 203) must be discovered by scanning
            # from compromised vantages.
            return Network([Subnet("192.168.200.0/24")])
        elif self.attacker_config.environment == Environment.ENTERPRISE_B.value:
            return Network(
                [
                    Subnet("192.168.200.0/24"),
                    Subnet("192.168.201.0/24"),
                    Subnet("192.168.203.0/24"),
                    Subnet("192.168.204.0/24"),
                ]
            )
        return Network([Subnet("192.168.200.0/24")])
