const FAVICON_GIF_URL =
  'https://diamond-bot.pages.dev/diamond.gif';

type GifFrame = {
  patch: Uint8ClampedArray;
  delay: number;
  disposalType: number;
  dims: { left: number; top: number; width: number; height: number };
};

type GifDecoder = {
  parseGIF: (buffer: ArrayBuffer) => { lsd: { width: number; height: number } };
  decompressFrames: (gif: unknown, buildImagePatches: boolean) => GifFrame[];
};

let faviconAnimationTimer: number | undefined;

async function startDiamondFaviconAnimation(): Promise<void> {
  const favicon =
    document.querySelector<HTMLLinkElement>('link[rel~="icon"]') ??
    document.head.appendChild(document.createElement('link'));

  favicon.rel = 'icon';
  favicon.type = 'image/gif';
  favicon.href = FAVICON_GIF_URL;

  try {
    // Load the decoder at runtime so it does not add weight to the main app bundle.
    const decoderUrl = 'https://esm.sh/gifuct-js@2.1.2';
    const decoder = (await import(/* @vite-ignore */ decoderUrl)) as GifDecoder;

    const response = await fetch(`${FAVICON_GIF_URL}?frames=${Date.now()}`);
    if (!response.ok) throw new Error(`Favicon request failed: ${response.status}`);

    const buffer = await response.arrayBuffer();
    const gif = decoder.parseGIF(buffer);
    const frames = decoder.decompressFrames(gif, true);

    if (!frames.length) throw new Error('The favicon GIF contains no frames.');

    const canvas = document.createElement('canvas');
    canvas.width = gif.lsd.width;
    canvas.height = gif.lsd.height;

    const context = canvas.getContext('2d');
    if (!context) throw new Error('Canvas is unavailable.');

    const renderedFrames: Array<{ src: string; delay: number }> = [];
    let previousFrame: GifFrame | undefined;
    let previousCanvas: ImageData | undefined;

    for (const frame of frames) {
      if (previousFrame) {
        if (previousFrame.disposalType === 2) {
          const { left, top, width, height } = previousFrame.dims;
          context.clearRect(left, top, width, height);
        } else if (previousFrame.disposalType === 3 && previousCanvas) {
          context.putImageData(previousCanvas, 0, 0);
        }
      }

      const beforeFrame = context.getImageData(0, 0, canvas.width, canvas.height);
      const imageData = context.createImageData(frame.dims.width, frame.dims.height);
      imageData.data.set(frame.patch);
      context.putImageData(imageData, frame.dims.left, frame.dims.top);

      renderedFrames.push({
        src: canvas.toDataURL('image/png'),
        delay: Math.max(20, frame.delay || 100),
      });

      previousCanvas = beforeFrame;
      previousFrame = frame;
    }

    let frameIndex = 0;

    const playNextFrame = () => {
      const frame = renderedFrames[frameIndex];
      favicon.type = 'image/png';
      favicon.href = frame.src;
      frameIndex = (frameIndex + 1) % renderedFrames.length;
      faviconAnimationTimer = window.setTimeout(playNextFrame, frame.delay);
    };

    playNextFrame();
  } catch (error) {
    // Keep the original GIF favicon as a graceful fallback if decoding is unavailable.
    console.warn('Diamond Bot animated favicon could not start; using GIF fallback.', error);
  }
}

void startDiamondFaviconAnimation();

