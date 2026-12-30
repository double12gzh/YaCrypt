//! CLI 结构定义、子命令分发与 Shell 自动补全模块

mod args;
mod completions;
mod crypto_cmds;
mod helpers;
mod json;
mod key_cmds;
mod progress;

#[cfg(test)]
mod tests;

pub use args::{Cli, Commands, CompletionShell};
pub use completions::{cmd_completions, render_completions_script};
pub use crypto_cmds::{
    cmd_decrypt_workflow, cmd_encrypt_file_with_key_cli, cmd_encrypt_workflow, DecryptCliArgs,
    EncryptCliArgs, EncryptCliMode,
};
pub use helpers::prompt_password_confirm;
pub use key_cmds::{
    cmd_change_key_password, cmd_decrypt_backup, cmd_generate_protected_key,
    cmd_generate_strong_password, cmd_inspect_file, cmd_key_export, cmd_key_import, cmd_key_label,
    cmd_key_list, cmd_key_show, cmd_key_verify,
};
