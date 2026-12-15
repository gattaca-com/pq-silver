use silver_common::Nanos;

const COLUMNS_PER_SECOND: usize = 4;
pub const COLUMN_MS: f64 = 1_000.0 / COLUMNS_PER_SECOND as f64;
const LEVELS: [char; 9] = [' ', '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// A slot as one text row of `COLUMN_MS` columns; times past the slot land
/// in its last column.
pub struct SlotAxis {
    columns: usize,
}

impl SlotAxis {
    pub fn new(slot: Nanos) -> Self {
        Self { columns: (slot.as_millis() / COLUMN_MS).ceil().max(1.0) as usize }
    }

    pub fn seconds(&self) -> String {
        let seconds = self.columns.div_ceil(COLUMNS_PER_SECOND);
        (0..seconds).map(|second| format!("{second:<COLUMNS_PER_SECOND$}")).collect()
    }

    /// Bar heights scaled to the fullest column.
    pub fn histogram(&self, ms: impl Iterator<Item = f64>) -> String {
        let mut counts = vec![0_usize; self.columns];
        ms.for_each(|ms| counts[self.column(ms)] += 1);
        let fullest = counts.iter().copied().max().unwrap_or(0).max(1);
        counts.iter().map(|&count| LEVELS[(count * 8).div_ceil(fullest)]).collect()
    }

    pub fn marks(&self, marks: impl Iterator<Item = (f64, char)>) -> String {
        let mut row = vec![' '; self.columns];
        marks.for_each(|(ms, mark)| row[self.column(ms)] = mark);
        row.into_iter().collect()
    }

    fn column(&self, ms: f64) -> usize {
        ((ms / COLUMN_MS) as usize).min(self.columns - 1)
    }
}
