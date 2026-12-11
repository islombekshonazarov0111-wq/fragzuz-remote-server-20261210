import { z } from 'zod';
const keyboardKeys = ['Enter', 'Backspace', 'Delete', 'Tab', 'ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Escape', 'Home', 'End', 'PageUp', 'PageDown', 'Insert', 'Space', 'Meta', ...'abcdefghijklmnopqrstuvwxyz0123456789'.split(''), ...Array.from({ length: 12 }, (_, i) => 'F' + (i + 1))];
export const capabilitySchema = z.object({ screen: z.boolean().default(false), camera: z.boolean().default(false), microphone: z.boolean().default(false), control: z.boolean().default(false) });
export function authorizeCommand(command, args, capabilities) {
    const c = capabilitySchema.parse(capabilities || {});
    if (command === 'pointer') {
        const position = { x: z.number().min(0).max(1), y: z.number().min(0).max(1) };
        z.discriminatedUnion('action', [z.object({ action: z.enum(['right', 'double']), ...position }).strict(), z.object({ action: z.literal('wheel'), ...position, delta: z.number().int().min(-600).max(600).refine(v => v !== 0 && v % 120 === 0) }).strict()]).parse(args);
    }
    if (command === 'volume')
        z.object({ action: z.enum(['up', 'down', 'mute']) }).strict().parse(args);
    if (command === 'insertText')
        z.object({ text: z.string().min(1).max(4096) }).strict().parse(args);
    if (command === 'key')
        z.object({ key: z.enum(keyboardKeys), ctrl: z.boolean().default(false), shift: z.boolean().default(false), alt: z.boolean().default(false), meta: z.boolean().default(false) }).strict().parse(args);
    if (command === 'source') {
        const source = z.enum(['screen', 'front', 'back', 'none']).parse(args?.source);
        if (source === 'screen' && !c.screen)
            throw new Error('Ekran uchun telefonda/kompyuterda ruxsat berilmagan');
        if ((source === 'front' || source === 'back') && !c.camera)
            throw new Error('Kamera uchun shu seansga ruxsat berilmagan');
    }
    if (command === 'microphone' && args?.enabled !== false && !c.microphone)
        throw new Error('Mikrofon uchun shu seansga ruxsat berilmagan');
    if (['tap', 'swipe', 'pointer', 'text', 'key', 'insertText', 'volume', 'home', 'back', 'lock', 'wake', 'keepAwake'].includes(command) && !c.control)
        throw new Error('Boshqaruv uchun shu seansga ruxsat berilmagan');
}
