//! Unicode 安全的单行文本框光标编辑原语（←/→/Home/End/Delete/Backspace/Ctrl+W/Ctrl+U）

use super::types::{is_backspace_key, is_clear_line_key, plain_char};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use yacrypt_core::utils::is_terminal_unsafe_char;

/// 单行文本按键编辑结果
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextEditResult {
    /// 未命中任何文本编辑按键
    Ignored,
    /// 仅移动了光标（文本内容未改变）
    Moved,
    /// 修改了文本内容
    Modified,
}

fn no_extra_mods(mods: KeyModifiers) -> bool {
    !mods.intersects(
        KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER | KeyModifiers::META,
    )
}

fn is_ctrl_only(mods: KeyModifiers) -> bool {
    mods.contains(KeyModifiers::CONTROL)
        && !mods.intersects(KeyModifiers::ALT | KeyModifiers::SUPER | KeyModifiers::META)
}

fn is_delete_word_key(key: KeyEvent) -> bool {
    is_ctrl_only(key.modifiers) && matches!(key.code, KeyCode::Char('w') | KeyCode::Char('W'))
}

fn is_home_key(key: KeyEvent) -> bool {
    (key.code == KeyCode::Home && no_extra_mods(key.modifiers))
        || (is_ctrl_only(key.modifiers)
            && matches!(key.code, KeyCode::Char('a') | KeyCode::Char('A')))
}

fn is_end_key(key: KeyEvent) -> bool {
    (key.code == KeyCode::End && no_extra_mods(key.modifiers))
        || (is_ctrl_only(key.modifiers)
            && matches!(key.code, KeyCode::Char('e') | KeyCode::Char('E')))
}

/// 将距末尾字符偏移 `cursor_from_end` 转换为合法的 UTF-8 字节边界索引
pub(crate) fn byte_index_from_end(text: &str, cursor_from_end: usize) -> usize {
    if cursor_from_end == 0 {
        return text.len();
    }
    let char_len = text.chars().count();
    let target_char = char_len.saturating_sub(cursor_from_end);
    text.char_indices().nth(target_char).map(|(idx, _)| idx).unwrap_or(text.len())
}

/// 按距末尾偏移拆分文本为 `(光标前, 光标处字符, 光标后)`，供渲染层零偏移绘制块光标
pub(crate) fn split_text_at_cursor(
    text: &str,
    cursor_from_end: usize,
) -> (&str, Option<char>, &str) {
    let byte_pos = byte_index_from_end(text, cursor_from_end);
    let before = &text[..byte_pos];
    let rest = &text[byte_pos..];
    let mut chars = rest.chars();
    match chars.next() {
        Some(ch) => (before, Some(ch), chars.as_str()),
        None => (before, None, ""),
    }
}

/// 在当前光标位置插入一段字符流（用于 Bracketed Paste）
pub(crate) fn insert_chars_at_cursor(
    buf: &mut String,
    cursor_from_end: &mut usize,
    chars: impl Iterator<Item = char>,
) {
    let char_len = buf.chars().count();
    *cursor_from_end = (*cursor_from_end).min(char_len);
    let byte_pos = byte_index_from_end(buf, *cursor_from_end);
    if byte_pos == buf.len() {
        buf.extend(chars);
    } else {
        let mut insert_at = byte_pos;
        for c in chars {
            buf.insert(insert_at, c);
            insert_at += c.len_utf8();
        }
    }
}

/// 删除光标前一个词或路径段（`Ctrl+W`）：
/// 先跳过紧邻空白，再按路径分隔符（`/` / `\`）或词边界向前回退删除
fn delete_word_backward(buf: &mut String, cursor_from_end: &mut usize) -> bool {
    let char_len = buf.chars().count();
    *cursor_from_end = (*cursor_from_end).min(char_len);
    let byte_pos = byte_index_from_end(buf, *cursor_from_end);
    if byte_pos == 0 {
        return false;
    }

    let prefix = &buf[..byte_pos];
    let mut cut = prefix.len();
    let mut rev_chars = prefix.char_indices().rev().peekable();

    // 1. 跳过紧邻光标前的空白字符
    while let Some(&(idx, ch)) = rev_chars.peek() {
        if ch.is_whitespace() {
            cut = idx;
            rev_chars.next();
        } else {
            break;
        }
    }

    // 2. 若紧邻路径分隔符（如 `/tmp/docs/`），先吞掉连续分隔符再删前一段路径名
    while let Some(&(idx, ch)) = rev_chars.peek() {
        if ch == '/' || ch == '\\' {
            cut = idx;
            rev_chars.next();
        } else {
            break;
        }
    }

    // 3. 删除连续的非空白、非路径分隔符词段
    while let Some(&(idx, ch)) = rev_chars.peek() {
        if !ch.is_whitespace() && ch != '/' && ch != '\\' {
            cut = idx;
            rev_chars.next();
        } else {
            break;
        }
    }

    if cut == byte_pos {
        return false;
    }
    buf.replace_range(cut..byte_pos, "");
    true
}

/// 统一处理所有路径与别名单行输入框的光标移动与文本编辑按键
pub(crate) fn apply_text_edit_key(
    buf: &mut String,
    cursor_from_end: &mut usize,
    key: KeyEvent,
) -> TextEditResult {
    let char_len = buf.chars().count();
    *cursor_from_end = (*cursor_from_end).min(char_len);

    if is_clear_line_key(key) {
        let changed = !buf.is_empty();
        buf.clear();
        *cursor_from_end = 0;
        return if changed { TextEditResult::Modified } else { TextEditResult::Moved };
    }
    if is_delete_word_key(key) {
        return if delete_word_backward(buf, cursor_from_end) {
            TextEditResult::Modified
        } else {
            TextEditResult::Moved
        };
    }
    if is_home_key(key) {
        *cursor_from_end = char_len;
        return TextEditResult::Moved;
    }
    if is_end_key(key) {
        *cursor_from_end = 0;
        return TextEditResult::Moved;
    }
    if key.code == KeyCode::Left && no_extra_mods(key.modifiers) {
        *cursor_from_end = (*cursor_from_end + 1).min(char_len);
        return TextEditResult::Moved;
    }
    if key.code == KeyCode::Right && no_extra_mods(key.modifiers) {
        *cursor_from_end = cursor_from_end.saturating_sub(1);
        return TextEditResult::Moved;
    }
    if is_backspace_key(key) {
        let byte_pos = byte_index_from_end(buf, *cursor_from_end);
        if byte_pos == 0 {
            return TextEditResult::Moved;
        }
        if let Some((prev_idx, _)) = buf[..byte_pos].char_indices().next_back() {
            buf.replace_range(prev_idx..byte_pos, "");
            return TextEditResult::Modified;
        }
        return TextEditResult::Moved;
    }
    if key.code == KeyCode::Delete && no_extra_mods(key.modifiers) {
        if *cursor_from_end == 0 {
            return TextEditResult::Moved;
        }
        let byte_pos = byte_index_from_end(buf, *cursor_from_end);
        if let Some(ch) = buf[byte_pos..].chars().next() {
            buf.replace_range(byte_pos..byte_pos + ch.len_utf8(), "");
            *cursor_from_end = cursor_from_end.saturating_sub(1);
            return TextEditResult::Modified;
        }
        return TextEditResult::Moved;
    }
    if let Some(c) = plain_char(key) {
        if is_terminal_unsafe_char(c) {
            return TextEditResult::Ignored;
        }
        let byte_pos = byte_index_from_end(buf, *cursor_from_end);
        buf.insert(byte_pos, c);
        return TextEditResult::Modified;
    }
    TextEditResult::Ignored
}
