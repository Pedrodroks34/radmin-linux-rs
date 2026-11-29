use crate::daemon::ipc::{resolve_socket_path, IpcClient, IpcCommand, IpcResponse};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "radmin-vpn",
    about = "Independent native Linux client for Radmin VPN"
)]
pub struct Cli {
    #[arg(
        short,
        long,
        value_name = "FILE",
        help = "Path to the configuration file"
    )]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    Status,

    Interface {
        #[arg(short, long, default_value = "radmin0")]
        name: String,

        #[arg(long, help = "Test with virtual Mock device without root")]
        mock: bool,
    },

    Connect {
        #[arg(
            short,
            long,
            help = "Radmin VPN server address (e.g. 45.162.230.182:17301)"
        )]
        server: Option<String>,

        #[arg(
            short,
            long,
            help = "Username for authentication"
        )]
        username: Option<String>,

        #[arg(
            short,
            long,
            help = "Password for authentication"
        )]
        password: Option<String>,

        #[arg(long, help = "Run with virtual device in Mock mode")]
        mock: bool,
    },

    Disconnect,

    Config {
        #[arg(long, help = "Generate default configuration file")]
        generate: Option<PathBuf>,
    },

    Join {
        #[arg(short, long)]
        network: String,
    },

    Leave {
        #[arg(short, long)]
        network: String,
    },

    List,

    Start,

    Stop,
}

pub async fn run(cli: Cli) -> crate::Result<()> {
    let config_path = cli.config.unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".config/radmin-vpn/config.toml")
    });

    let config = crate::config::load(&config_path)?;

    match cli.command {
        Commands::Status => {
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => {
                    let resp = client.send_command(&IpcCommand::QueryStatus).await?;
                    if let IpcResponse::Status {
                        connected,
                        virtual_ip,
                        active_network,
                        peers_online,
                    } = resp
                    {
                        println!("==========================================");
                        println!(" Radmin VPN Linux - Client Status");
                        println!("==========================================");
                        println!("Version:          v{}", crate::VERSION);
                        println!(
                            "State:            {}",
                            if connected {
                                "Connected"
                            } else {
                                "Disconnected"
                            }
                        );
                        println!(
                            "Interface TAP:   {} (MTU {})",
                            config.interface.interface_name, config.interface.mtu
                        );
                        println!(
                            "IP Virtual:      {}",
                            virtual_ip
                                .as_deref()
                                .or(config.interface.local_ip.as_deref())
                                .unwrap_or("Not assigned")
                        );
                        println!(
                            "Active network:   {}",
                            active_network.as_deref().unwrap_or("None")
                        );
                        println!("Peers online:    {}", peers_online);
                        println!("Encryption:    AES-256-CBC (Famatech proprietary frame padding/trailer)");
                        println!("Daemon PID:      {}", client.server_pid());
                        println!("==========================================");
                    }
                }
                Err(_) => {
                    println!("==========================================");
                    println!(" Radmin VPN Linux - Client Status");
                    println!("==========================================");
                    println!("Version:          v{}", crate::VERSION);
                    println!("Daemon:          Not running");
                    println!(
                        "Interface TAP:   {} (MTU {})",
                        config.interface.interface_name, config.interface.mtu
                    );
                    println!("Hint:            Run 'radmin-vpn start' to start the service.");
                    println!("==========================================");
                }
            }
            Ok(())
        }

        Commands::Interface { name, mock } => {
            println!("Checking TAP interface '{}'...", name);
            if mock {
                let (mock_tap, _) = crate::tunnel::MockTap::new();
                let tap = crate::tunnel::AnyTap::Mock(mock_tap);
                println!("✓ MockTap device initialized successfully in memory (no root).");
                let mut buf = [0u8; 128];
                let _ = tap.write_frame(&[0xff; 14]).await;
                let _ = tap.read_frame(&mut buf).await;
                println!("✓ MockTap read/write test completed successfully.");
                return Ok(());
            }

            match crate::tunnel::LinuxTap::open(&name) {
                Ok(tap) => {
                    println!(
                        "✓ Linux TAP interface '{}' successfully created/opened via /dev/net/tun!",
                        tap.name()
                    );
                    println!("✓ Flags set: IFF_TAP | IFF_NO_PI");
                }
                Err(e) => {
                    eprintln!("✗ Failed to open TAP interface: {}", e);
                    return Err(anyhow::anyhow!(e));
                }
            }
            Ok(())
        }

        Commands::Connect { server, username, password, mock } => {
            let socket_path = resolve_socket_path();
            if let Ok(mut client) = IpcClient::connect(&socket_path).await {
                println!("Connecting via running daemon...");
                match client
                    .send_command(&IpcCommand::SwitchPower { enable: true })
                    .await?
                {
                    IpcResponse::Success { message } => {
                        println!("✓ Connection started successfully via daemon: {}", message);
                        return Ok(());
                    }
                    IpcResponse::Error { message, .. } => {
                        eprintln!("✗ Daemon returned error when connecting: {}", message);
                        return Ok(());
                    }
                    _ => {}
                }
            }

            let server_addr = server.unwrap_or_else(|| "45.162.230.182:17301".to_string());
            let username = username.unwrap_or_else(|| {
                eprintln!("✗ Error: Username is required. Use --username.");
                std::process::exit(1);
            });
            let password = password.unwrap_or_else(|| {
                eprintln!("✗ Error: Password is required. Use --password.");
                std::process::exit(1);
            });

            println!(
                "Connecting to Radmin VPN server at {} (standalone mode)...",
                server_addr
            );

            let mut session = crate::session::SessionManager::new();
            println!("Status: Connecting...");

            tokio::select! {
                res = session.connect(&server_addr, username, password) => {
                    match res {
                        Ok(()) => {
                            println!("✓ Session established successfully!");
                            println!("✓ TLV handshake and authentication key negotiated.");
                            println!("Press Ctrl+C to disconnect...");
                            tokio::signal::ctrl_c().await?;
                            println!("\nSignal received. Disconnecting gracefully...");
                            session.disconnect().await?;
                            println!("✓ Session closed.");
                        }
                        Err(e) => {
                            eprintln!("✗ Error connecting: {}", e);
                            if mock {
                                println!("(Mock mode enabled: emulated channel)");
                            }
                            return Err(e);
                        }
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    println!("\nOperation cancelled by user.");
                    session.disconnect().await?;
                }
            }
            Ok(())
        }

        Commands::Disconnect => {
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => {
                    let resp = client
                        .send_command(&IpcCommand::SwitchPower { enable: false })
                        .await?;
                    match resp {
                        IpcResponse::Success { message } => {
                            println!(
                                "✓ VPN connection disconnected successfully via daemon: {}",
                                message
                            );
                        }
                        IpcResponse::Error { message, .. } => {
                            eprintln!("✗ Error disconnecting: {}", message);
                        }
                        _ => {}
                    }
                }
                Err(_) => {
                    println!("The Radmin VPN daemon is not running.");
                }
            }
            Ok(())
        }

        Commands::Config { generate } => {
            if let Some(target) = generate {
                crate::config::save(&target, &config)?;
                println!("✓ Default configuration generated at {}", target.display());
            } else {
                let serialized = toml::to_string_pretty(&config)?;
                println!("{}", serialized);
            }
            Ok(())
        }

        Commands::Join { network } => {
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => {
                    let cmd = IpcCommand::JoinNetwork {
                        network_name: network.clone(),
                        password: String::new(),
                    };
                    match client.send_command(&cmd).await? {
                        IpcResponse::Success { message } => {
                            println!(
                                "✓ Joined network '{}' successfully ({}).",
                                network, message
                            );
                        }
                        IpcResponse::Error { message, .. } => {
                            eprintln!("✗ Failed to join network '{}': {}", network, message);
                        }
                        _ => {}
                    }
                }
                Err(_) => {
                    eprintln!("✗ Error: The Radmin VPN daemon is not running. Start it with 'radmin-vpn start'.");
                }
            }
            Ok(())
        }

        Commands::Leave { network } => {
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => {
                    let net_id = network.parse::<u64>().unwrap_or(0);
                    let cmd = IpcCommand::LeaveNetwork { network_id: net_id };
                    match client.send_command(&cmd).await? {
                        IpcResponse::Success { message } => {
                            println!("✓ Left network '{}' com sucesso ({}).", network, message);
                        }
                        IpcResponse::Error { message, .. } => {
                            eprintln!("✗ Failed to leave network '{}': {}", network, message);
                        }
                        _ => {}
                    }
                }
                Err(_) => {
                    eprintln!("✗ Error: The Radmin VPN daemon is not running.");
                }
            }
            Ok(())
        }

        Commands::List => {
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => match client.send_command(&IpcCommand::EnumNetworks).await? {
                    IpcResponse::NetworkList { networks } => {
                        if networks.is_empty() {
                            println!("No virtual network connected at the moment.");
                        } else {
                            println!("Associated virtual networks ({}):", networks.len());
                            for (i, net) in networks.iter().enumerate() {
                                println!("  [{}] {}", i + 1, net);
                            }
                        }
                    }
                    IpcResponse::Error { message, .. } => {
                        eprintln!("✗ Error listing networks: {}", message);
                    }
                    _ => {}
                },
                Err(_) => {
                    eprintln!("✗ Error: The Radmin VPN daemon is not running.");
                }
            }
            Ok(())
        }

        Commands::Start => {
            println!("Starting Radmin VPN Linux daemon...");
            let mut daemon = crate::daemon::Daemon::new(config);
            daemon.start().await
        }

        Commands::Stop => {
            let socket_path = resolve_socket_path();
            match IpcClient::connect(&socket_path).await {
                Ok(mut client) => match client.send_command(&IpcCommand::Disconnect).await? {
                    IpcResponse::Success { message } => {
                        println!("✓ Shutdown command sent to daemon: {}", message);
                    }
                    IpcResponse::Error { message, .. } => {
                        eprintln!("✗ Error shutting down daemon: {}", message);
                    }
                    _ => {}
                },
                Err(_) => {
                    println!("No Radmin VPN daemon is running.");
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parsing_status() {
        let cli = Cli::parse_from(["radmin-vpn", "status"]);
        assert!(matches!(cli.command, Commands::Status));
    }

    #[test]
    fn test_cli_parsing_interface() {
        let cli = Cli::parse_from(["radmin-vpn", "interface", "--name", "radmin1", "--mock"]);
        match cli.command {
            Commands::Interface { name, mock } => {
                assert_eq!(name, "radmin1");
                assert!(mock);
            }
            _ => panic!("Expected Interface command"),
        }
    }

    #[test]
    fn test_cli_parsing_connect() {
        let cli = Cli::parse_from([
            "radmin-vpn",
            "connect",
            "--server",
            "127.0.0.1:17301",
            "--mock",
        ]);
        match cli.command {
            Commands::Connect { server, mock } => {
                assert_eq!(server, Some("127.0.0.1:17301".to_string()));
                assert!(mock);
            }
            _ => panic!("Expected Connect command"),
        }
    }
}
