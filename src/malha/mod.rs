//! A malha: os canais com os peers e o caminho de cada quadro entre eles e esta máquina.
//!
//! Este nó disca cada peer elegível pela sessão de propósito 5 no servidor dele (o iniciador) e
//! aceita as ofertas que chegam pela anexação (o aceitante). Em cada conexão intermediada, os
//! caminhos correm em paralelo, cada um quando os dados dele chegam: o TCP direto,
//! as duas tentativas UDP (S_L com os candidatos locais e S_M com o endpoint do UES; spec 04) e
//! o relay, que pareia cedo mas só autentica quando a regra de §7.4 libera. O primeiro caminho
//! que conclui o handshake de peer vence; os outros fecham. No modo só relay (§7.5), só o relay.

pub mod caminho;
pub mod constantes;
pub mod elo;
pub mod escudo;
pub mod fila;
pub mod malha;
pub mod negociacao;
pub mod qos;
pub mod servidores_lan;
pub mod tipos;
pub mod transferencia;

pub use caminho::*;
pub use constantes::*;
pub use elo::*;
pub use escudo::*;
pub use fila::*;
pub use malha::*;
pub use negociacao::*;
pub use qos::*;
pub use servidores_lan::*;
pub use tipos::*;
pub use transferencia::*;
