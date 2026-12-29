// Pure ordering rules for chat folder tabs.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderError {
    OutOfBounds,
    Locked,
    NotFound,
}

/// Remove duplicate folder IDs while preserving the first occurrence.
pub fn dedup_preserve_order(ids: &[i32]) -> Vec<i32> {
    let mut out = Vec::with_capacity(ids.len());
    for &id in ids {
        if !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

/// Apply saved local ordering onto the current folder list.
///
/// - Folders present in both lists appear first, in `saved_ids` order.
/// - Deleted folders (only in `saved_ids`) are dropped.
/// - Newly created folders (only in `current_ids`) stay at the end in server order.
/// - Returns `(merged, changed)` where `changed` reflects whether ordering shifted.
pub fn merge_order(current_ids: &[i32], saved_ids: &[i32]) -> (Vec<i32>, bool) {
    let current = dedup_preserve_order(current_ids);
    if saved_ids.is_empty() || current.len() < 2 {
        return (current, false);
    }

    let mut merged = Vec::with_capacity(current.len());
    for &saved in saved_ids {
        if current.contains(&saved) && !merged.contains(&saved) {
            merged.push(saved);
        }
    }
    for &id in &current {
        if !merged.contains(&id) {
            merged.push(id);
        }
    }
    let changed = merged != current;
    (merged, changed)
}

/// Reorder `from_index` to `to_index` within `[0, unlocked_limit)`.
pub fn reorder(
    current_ids: &[i32],
    from_index: usize,
    to_index: usize,
    unlocked_limit: usize,
) -> Result<Vec<i32>, OrderError> {
    let mut list = dedup_preserve_order(current_ids);
    if from_index >= list.len() || to_index >= list.len() {
        return Err(OrderError::OutOfBounds);
    }
    if from_index >= unlocked_limit || to_index >= unlocked_limit {
        return Err(OrderError::Locked);
    }
    if from_index != to_index {
        let item = list.remove(from_index);
        list.insert(to_index, item);
    }
    Ok(list)
}

/// Move `filter_id` left (`delta < 0`) or right (`delta > 0`) within `[0, unlocked_limit)`.
pub fn move_relative(
    current_ids: &[i32],
    filter_id: i32,
    delta: i32,
    unlocked_limit: usize,
) -> Result<Vec<i32>, OrderError> {
    let list = dedup_preserve_order(current_ids);
    let from = list
        .iter()
        .position(|&id| id == filter_id)
        .ok_or(OrderError::NotFound)?;
    let to_signed = (from as i128).checked_add(delta as i128).ok_or(OrderError::OutOfBounds)?;
    if to_signed < 0 || to_signed >= list.len() as i128 {
        return Err(OrderError::OutOfBounds);
    }
    let to = to_signed as usize;
    reorder(&list, from, to, unlocked_limit)
}

/// Build the folder order sent to Telegram servers.
///
/// On non-Premium accounts, Telegram requires "All Chats" (`FilterId(0)`) to be
/// at index 0. Moving `0` to the front only in the outgoing RPC keeps custom
/// folder relative ordering synced across devices while desktop preserves the
/// user's exact local placement of "All Chats".
pub fn build_server_order(local_ids: &[i32], is_premium: bool) -> Vec<i32> {
    let list = dedup_preserve_order(local_ids);
    if is_premium {
        return list;
    }
    if let Some(pos) = list.iter().position(|&id| id == 0) {
        if pos > 0 {
            let mut server = Vec::with_capacity(list.len());
            server.push(0);
            for &id in &list {
                if id != 0 {
                    server.push(id);
                }
            }
            return server;
        }
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_keeps_saved_order_drops_deleted_appends_new() {
        let current = vec![0, 2, 3, 4, 9];
        let saved = vec![4, 77, 0, 2, 4, 3];
        let (merged, changed) = merge_order(&current, &saved);
        assert_eq!(merged, vec![4, 0, 2, 3, 9]);
        assert!(changed);
    }

    #[test]
    fn merge_reports_unchanged_when_already_matching() {
        let current = vec![3, 0, 2];
        let saved = vec![3, 0, 2];
        let (merged, changed) = merge_order(&current, &saved);
        assert_eq!(merged, vec![3, 0, 2]);
        assert!(!changed);
    }

    #[test]
    fn reorder_moves_all_chats_freely_left_and_right() {
        let list = vec![0, 2, 3, 4, 5];
        let right = reorder(&list, 0, 3, 5).unwrap();
        assert_eq!(right, vec![2, 3, 4, 0, 5]);
        let left = reorder(&right, 4, 1, 5).unwrap();
        assert_eq!(left, vec![2, 5, 3, 4, 0]);
    }

    #[test]
    fn reorder_rejects_locked_or_out_of_bounds() {
        let list = vec![0, 2, 3, 4];
        assert_eq!(reorder(&list, 0, 3, 3), Err(OrderError::Locked));
        assert_eq!(reorder(&list, 3, 0, 3), Err(OrderError::Locked));
        assert_eq!(reorder(&list, 0, 4, 5), Err(OrderError::OutOfBounds));
    }

    #[test]
    fn move_relative_steps_and_bounds() {
        let list = vec![0, 10, 20, 30];
        let moved = move_relative(&list, 20, -1, 4).unwrap();
        assert_eq!(moved, vec![0, 20, 10, 30]);
        let moved2 = move_relative(&moved, 20, -1, 4).unwrap();
        assert_eq!(moved2, vec![20, 0, 10, 30]);
        assert_eq!(move_relative(&moved2, 20, -1, 4), Err(OrderError::OutOfBounds));
        assert_eq!(move_relative(&moved2, 999, 1, 4), Err(OrderError::NotFound));
        assert_eq!(move_relative(&moved2, 10, 1, 3), Err(OrderError::Locked));
        assert_eq!(move_relative(&moved2, 10, i32::MIN, 4), Err(OrderError::OutOfBounds));
    }

    #[test]
    fn server_order_moves_all_to_front_only_for_non_premium() {
        let local = vec![2, 3, 0, 4, 5];
        assert_eq!(build_server_order(&local, false), vec![0, 2, 3, 4, 5]);
        assert_eq!(build_server_order(&local, true), vec![2, 3, 0, 4, 5]);
        assert_eq!(build_server_order(&[2, 3, 4], false), vec![2, 3, 4]);
    }
}
