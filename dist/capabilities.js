import { z } from 'zod';
export const capabilitySchema = z.object({ screen: z.boolean().default(false), camera: z.boolean().default(false), microphone: z.boolean().default(false), control: z.boolean().default(false) });
export function authorizeCommand(command, args, capabilities) {
    const c = capabilitySchema.parse(capabilities || {});
    if (command === 'key')
        z.object({ key: z.enum(['Enter', 'Backspace', 'Delete', 'Tab', 'ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Escape', 'Home', 'End', 'PageUp', 'PageDown', 'a', 'c', 'v', 'x', 'z', 'y', 'f', 's']), ctrl: z.boolean().default(false), shift: z.boolean().default(false) }).strict().parse(args);
    if (command === 'source') {
        const source = z.enum(['screen', 'front', 'back', 'none']).parse(args?.source);
        if (source === 'screen' && !c.screen)
            throw new Error('Ekran uchun telefonda/kompyuterda ruxsat berilmagan');
        if ((source === 'front' || source === 'back') && !c.camera)
            throw new Error('Kamera uchun shu seansga ruxsat berilmagan');
    }
    if (command === 'microphone' && args?.enabled !== false && !c.microphone)
        throw new Error('Mikrofon uchun shu seansga ruxsat berilmagan');
    if (['tap', 'swipe', 'text', 'key', 'home', 'back', 'lock', 'wake', 'keepAwake'].includes(command) && !c.control)
        throw new Error('Boshqaruv uchun shu seansga ruxsat berilmagan');
}
