import { createRoot } from 'react-dom/client';
import { ControlPlaneApp } from './ControlPlaneApp.tsx';
import './index.css';

createRoot(document.getElementById('root')!).render(<ControlPlaneApp />);
