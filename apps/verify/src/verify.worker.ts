import { verifyArchiveBytes } from "@tessera-verify/verify";

interface WorkerRequest {
  id: number;
  bytes: Uint8Array;
}

const scope = self as unknown as {
  onmessage: ((event: MessageEvent<WorkerRequest>) => void) | null;
  postMessage: (message: unknown) => void;
};

scope.onmessage = (event) => {
  if (event.origin !== self.location.origin) return;
  const { id, bytes } = event.data;
  void verifyArchiveBytes(bytes)
    .then((result) => scope.postMessage({ id, result }))
    .catch((error: unknown) =>
      scope.postMessage({
        id,
        error: error instanceof Error ? error.message : String(error),
      }),
    );
};
