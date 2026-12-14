use tiktoken_rs::{
    CoreBPE, cl100k_base_singleton, o200k_base_singleton, o200k_harmony_singleton,
    p50k_base_singleton, r50k_base_singleton,
};

/// Resolved tokenizer profile reused across all files in a repository scan
/// so model string normalization happens once instead of per file.
#[derive(Clone, Copy)]
pub(crate) enum TokenCounter {
    Exact(&'static CoreBPE),
    Heuristic,
}

impl TokenCounter {
    pub(crate) fn for_model(model_or_tokenizer: &str) -> Self {
        match resolve_bpe(model_or_tokenizer) {
            Some(bpe) => Self::Exact(bpe),
            None => Self::Heuristic,
        }
    }

    pub(crate) fn count(&self, text: &str) -> usize {
        if text.is_empty() {
            return 0;
        }
        match self {
            Self::Exact(bpe) => bpe.encode_with_special_tokens(text).len(),
            Self::Heuristic => heuristic_tokens(text),
        }
    }
}

/// Returns whether the given model or tokenizer label resolves to an exact BPE profile.
pub fn is_exact_tokenizer(model_or_tokenizer: &str) -> bool {
    resolve_bpe_kind(model_or_tokenizer).is_some()
}

#[derive(Clone, Copy)]
enum BpeKind {
    Cl100kBase,
    O200kBase,
    O200kHarmony,
    P50kBase,
    R50kBase,
}

fn resolve_bpe_kind(model_or_tokenizer: &str) -> Option<BpeKind> {
    let model = model_or_tokenizer.trim().to_ascii_lowercase();
    if model == "cl100k_base"
        || (model.starts_with("gpt-4")
            && !model.starts_with("gpt-4o")
            && !model.starts_with("gpt-4.1")
            && !model.starts_with("gpt-4.5"))
        || model.starts_with("gpt-3.5")
        || model.starts_with("text-embedding-3")
    {
        Some(BpeKind::Cl100kBase)
    } else if model == "o200k_base"
        || model.starts_with("gpt-5")
        || model.starts_with("gpt-4o")
        || model.starts_with("gpt-4.1")
        || model.starts_with("gpt-4.5")
        || model.starts_with("o1")
        || model.starts_with("o3")
        || model.starts_with("o4")
        || model.starts_with("codex-")
    {
        Some(BpeKind::O200kBase)
    } else if model == "o200k_harmony" || model.starts_with("gpt-oss") {
        Some(BpeKind::O200kHarmony)
    } else if model == "p50k_base" || model.starts_with("code-davinci") {
        Some(BpeKind::P50kBase)
    } else if model == "r50k_base" || model == "gpt2" || model == "davinci" {
        Some(BpeKind::R50kBase)
    } else if model.starts_with("gemini") {
        // Google Gemini models use heuristic tokenization
        None
    } else if model.starts_with("llama") || model.starts_with("llama-") {
        // Meta Llama models use heuristic tokenization
        None
    } else if model.starts_with("qwen") || model.starts_with("qwen-") {
        // Alibaba Qwen models use heuristic tokenization
        None
    } else {
        None
    }
}

fn resolve_bpe(model_or_tokenizer: &str) -> Option<&'static CoreBPE> {
    let kind = resolve_bpe_kind(model_or_tokenizer)?;
    let bpe = match kind {
        BpeKind::Cl100kBase => cl100k_base_singleton(),
        BpeKind::O200kBase => o200k_base_singleton(),
        BpeKind::O200kHarmony => o200k_harmony_singleton(),
        BpeKind::P50kBase => p50k_base_singleton(),
        BpeKind::R50kBase => r50k_base_singleton(),
    };
    Some(bpe)
}

fn heuristic_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let chars = text.chars().count();
    let words = text.split_whitespace().count();
    // Conservative fallback; deliberately labelled as an estimate in user docs.
    ((chars as f64 / 3.3).ceil() as usize).max(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_tokenizer_profiles_return_nonzero_for_nonempty_text() {
        assert!(TokenCounter::for_model("cl100k_base").count("hello world") > 0);
        assert!(TokenCounter::for_model("gpt-4o").count("hello world") > 0);
        assert!(TokenCounter::for_model("gpt-5").count("hello world") > 0);
        assert!(is_exact_tokenizer("o200k_base"));
        assert!(!is_exact_tokenizer("qwen3:14b"));
    }

    #[test]
    fn heuristic_handles_other_providers_and_empty_input() {
        let counter = TokenCounter::for_model("qwen3:14b");
        assert!(counter.count("hola mundo") > 0);
        assert_eq!(counter.count(""), 0);
    }

    #[test]
    fn gemini_llama_qwen_use_heuristic_tokenizer() {
        // These models don't have exact BPE profiles in tiktoken-rs
        assert!(!is_exact_tokenizer("gemini-1.5-pro"));
        assert!(!is_exact_tokenizer("gemini-1.5-flash"));
        assert!(!is_exact_tokenizer("llama-3.1-70b"));
        assert!(!is_exact_tokenizer("llama-3.1-8b"));
        assert!(!is_exact_tokenizer("qwen2.5-72b"));
        assert!(!is_exact_tokenizer("qwen2.5-7b"));

        // But they should still produce non-zero counts via heuristic
        assert!(TokenCounter::for_model("gemini-1.5-pro").count("test") > 0);
        assert!(TokenCounter::for_model("llama-3.1-70b").count("test") > 0);
        assert!(TokenCounter::for_model("qwen2.5-72b").count("test") > 0);
    }
}
