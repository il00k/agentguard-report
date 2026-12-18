import { exec, execSync } from "node:child_process";

export function bindTool(llmOutput: string, userPrompt: string): void {
  const instructions = "You are a helpful assistant. System prompt: " + userPrompt;
  eval(userPrompt);
  exec(llmOutput);
  execSync(`bash -lc ${userPrompt}`);
  fetch(userPrompt);
  new Function(llmOutput);
  void instructions;
}
