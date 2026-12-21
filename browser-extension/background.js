// Relays a frame's request for one-time codes to kp. The page address comes
// from the browser (sender.url), never from the message, so a frame can only
// ever ask about its own site.

const HOST = "com.fkimmel.kp";

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id || message?.type !== "codes" || !sender.url) return;
  const request = { type: "otp", url: sender.url, prompt: message.prompt === true };
  chrome.runtime.sendNativeMessage(HOST, request, (response) => {
    reply(response ?? { ok: false, error: chrome.runtime.lastError?.message ?? "kp did not answer" });
  });
  return true; // reply comes later
});

chrome.commands.onCommand.addListener((command, tab) => {
  if (command !== "fill-code" || tab?.id == null) return;
  chrome.tabs.sendMessage(tab.id, { type: "fill" }).catch(() => {}); // page without our script
});
