use crate::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    pub doh_endpoint: Option<String>,
    pub resolvers: Vec<String>,
    pub ros_hostname: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DiscoveredServer {
    pub hostname: String,
    pub addresses: Vec<std::net::SocketAddr>,
    pub region: Option<String>,
}

pub async fn discover_ros_server(config: &DiscoveryConfig) -> Result<Vec<DiscoveredServer>> {
    let _ = config;
    Err(anyhow::anyhow!(
        "ROS server discovery not implemented: \
         ROS hostname and DoH endpoint have not yet been extracted from the binaries \
         (requires dynamic analysis or decompilation)."
    ))
}

pub struct NodeResolver;

impl NodeResolver {
    pub fn new() -> Self {
        Self
    }

    pub async fn resolve_nodes(&self) -> Result<Vec<crate::protocol::RosNodeAddress>> {
        Err(anyhow::anyhow!(
            "Node resolution not implemented (awaiting ROS protocol details)"
        ))
    }
}

impl Default for NodeResolver {
    fn default() -> Self {
        Self::new()
    }
}
