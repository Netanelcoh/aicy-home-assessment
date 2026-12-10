import Anthropic from '@anthropic-ai/sdk';
import type { LlmClient, LlmCompletion, LlmRequest } from './llm-classifier.js';

/** Adapter from the Anthropic SDK to the minimal LlmClient interface. */
export class AnthropicLlmClient implements LlmClient {
  private readonly sdk: Anthropic;

  constructor(apiKey: string) {
    // Retries are done (and counted) by LlmClassifier, not hidden inside the SDK.
    this.sdk = new Anthropic({ apiKey, maxRetries: 0, timeout: 60_000 });
  }

  async complete(request: LlmRequest): Promise<LlmCompletion> {
    const response = await this.sdk.messages.create({
      model: request.model,
      max_tokens: request.maxTokens,
      system: request.system,
      messages: [{ role: 'user', content: request.user }],
    });
    const text = response.content
      .map((block) => (block.type === 'text' ? block.text : ''))
      .join('');
    return {
      text,
      inputTokens: response.usage.input_tokens,
      outputTokens: response.usage.output_tokens,
      stopReason: response.stop_reason ?? undefined,
    };
  }
}
