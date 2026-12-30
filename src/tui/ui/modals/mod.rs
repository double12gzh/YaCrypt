//! 模态弹窗渲染调度入口（表单弹窗、结果摘要、帮助指南与文件浏览器）

mod browser;
mod forms;
mod help;
mod summary;

pub(crate) use help::{help_guide_max_scroll, wrapped_line_count_untrimmed};

use crate::tui::app::{ModalState, TuiApp};
use ratatui::{
    style::{Color, Modifier, Style},
    Frame,
};

pub(super) fn render_modal(frame: &mut Frame, app: &TuiApp) {
    match &app.modal {
        ModalState::None => {}
        ModalState::PasswordPrompt { title, .. } => {
            forms::render_password_prompt_modal(frame, app, title)
        }
        ModalState::SymmetricPassword { focus_field } => {
            forms::render_symmetric_password_modal(frame, app, *focus_field)
        }
        ModalState::NewKeypair { for_encrypt, auto_generate, focus_field } => {
            forms::render_new_keypair_modal(frame, app, *for_encrypt, *auto_generate, *focus_field)
        }
        ModalState::ChangeKeyPassword { display_name, focus_field, .. } => {
            forms::render_change_key_password_modal(frame, app, display_name, *focus_field)
        }
        ModalState::SetKeyLabel { display_name, .. } => {
            forms::render_set_key_label_modal(frame, app, display_name)
        }
        ModalState::ExportKeyBundle {
            fingerprint,
            display_name,
            output_path,
            force,
            focus_field,
        } => forms::render_export_key_bundle_modal(
            frame,
            app,
            fingerprint,
            display_name,
            output_path,
            *force,
            *focus_field,
        ),
        ModalState::ImportKeyBundle { bundle_path, label, force, focus_field } => {
            forms::render_import_key_bundle_modal(
                frame,
                app,
                bundle_path,
                label,
                *force,
                *focus_field,
            )
        }
        ModalState::GeneratedPasswordDisplay { fingerprint, confirmed_saved, .. } => {
            forms::render_generated_password_modal(frame, app, fingerprint, *confirmed_saved)
        }
        ModalState::OperationSummary {
            kind,
            output_path,
            key_fingerprint,
            verified_signer_fp,
            companion_instr,
        } => summary::render_operation_summary_modal(
            frame,
            app,
            kind,
            output_path,
            key_fingerprint.as_deref(),
            verified_signer_fp.as_deref(),
            companion_instr,
        ),
        ModalState::PublicKeyCopyView { .. } => {}
        ModalState::KeyVerifyResult { report } => {
            summary::render_key_verify_result_modal(frame, app, report)
        }
        ModalState::HelpGuide { scroll } => help::render_help_guide_modal(frame, app, *scroll),
        ModalState::FileBrowser { target, current_dir, entries, selected_idx, show_hidden } => {
            browser::render_file_browser_modal(
                frame,
                app,
                target,
                current_dir,
                entries,
                *selected_idx,
                *show_hidden,
            )
        }
    }
}

pub(super) fn focus_style(focus_field: usize, idx: usize) -> Style {
    if focus_field == idx {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default()
    }
}
