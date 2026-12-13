/// V0 wire protocol families supported by `rx-providers`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolKind {
    AnthropicMessages,
    OpenAiResponses,
    OpenAiChatCompletions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderDescriptor {
    pub id: &'static str,
    pub protocol: ProtocolKind,
    pub stateless: bool,
}

/// Compile-time catalog of V0 wire protocol adapters.
pub const V0_PROTOCOLS: &[ProviderDescriptor] = &[
    ProviderDescriptor {
        id: "anthropic-messages",
        protocol: ProtocolKind::AnthropicMessages,
        stateless: true,
    },
    ProviderDescriptor {
        id: "openai-responses",
        protocol: ProtocolKind::OpenAiResponses,
        stateless: true,
    },
    ProviderDescriptor {
        id: "openai-chat-completions",
        protocol: ProtocolKind::OpenAiChatCompletions,
        stateless: true,
    },
];
