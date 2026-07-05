import { useFetcher, useRouteLoaderData } from 'react-router-dom';
import { cn } from 'tailwind-preset';
import { Dropdown, DropdownItem, DropdownSubMenu } from 'ui-components';

import { DFLink } from '@/components/DFLink';
import { AutoRefresh } from '@/components/header/AutoRefresh';
import { CaretDown } from '@/components/icons/common/CaretDown';
import { UserLine } from '@/components/icons/common/UserLine';
import { Mode, useTheme } from '@/theme/ThemeContext';

export function AppHeader() {
  const fetcher = useFetcher();
  const { mode } = useTheme();
  const { email } = useRouteLoaderData('root') as { email: string };
  const { setMode, userSelectedMode } = useTheme();

  return (
    <header
      className={cn(
        'fixed z-10 top-0 bg-bg-left-nav h-[56px] w-full border-b border-bg-top-header',
        'shadow-[0px_0px_2px_-2px_rgba(0,0,0,0.05),0px_2px_2px_-1px_rgba(0,0,0,0.10)]',
      )}
    >
      <div className="h-full flex items-center">
        <div className="mr-auto ml-3">
          <DFLink
            to="/"
            style={{
              all: 'unset',
              cursor: 'pointer',
              display: 'flex',
              height: '100%',
              alignItems: 'center',
              gap: '12px',
            }}
          >
            <div className="h-9 w-9 text-text-icon dark:text-brand-blue">
              <BrandLogo mode={mode} />
            </div>
            <div className="dark:text-text-text-and-icon text-text-text-inverse text-[18px] leading-9 font-semibold tracking-tight">
              Kyro9
            </div>
          </DFLink>
        </div>
        <div className="flex items-center gap-[18px] mr-6">
          <AutoRefresh />

          <div className="h-[16px] w-[1px] dark:bg-bg-grid-border bg-[#2C375F]" />

          <Dropdown
            triggerAsChild
            align="end"
            content={
              <>
                <DropdownSubMenu
                  triggerAsChild
                  content={
                    <>
                      <DropdownItem
                        selected={!userSelectedMode}
                        onSelect={() => {
                          setMode(undefined);
                        }}
                      >
                        System
                      </DropdownItem>
                      <DropdownItem
                        selected={userSelectedMode === 'light'}
                        onSelect={() => {
                          setMode('light');
                        }}
                      >
                        Light
                      </DropdownItem>
                      <DropdownItem
                        selected={userSelectedMode === 'dark'}
                        onSelect={() => {
                          setMode('dark');
                        }}
                      >
                        Dark
                      </DropdownItem>
                    </>
                  }
                >
                  Theme
                </DropdownSubMenu>
                <DropdownItem
                  onSelect={() => {
                    fetcher.submit(null, {
                      method: 'post',
                      action: '/data-component/auth/logout',
                    });
                  }}
                  className="text-status-error focus:text-status-error"
                >
                  Logout
                </DropdownItem>
              </>
            }
          >
            <button
              className="dark:text-text-text-and-icon text-bg-grid-border flex gap-[6px] items-center text-p1a"
              data-testid="buttonLoginUserDropdownId"
            >
              <div className="h-[18px] w-[18px]">
                <UserLine />
              </div>
              <div>{email}</div>
              <div className="h-3 w-3">
                <CaretDown />
              </div>
            </button>
          </Dropdown>
        </div>
      </div>
    </header>
  );
}

// BrandLogo — Kyro9 shield + K glyph (white-label brand mark).
const BrandLogo = ({ mode }: { mode: Mode }) => {
  const color = mode === 'light' ? '#006FE6' : '#2742e7';
  return (
    <svg
      width="100%"
      height="100%"
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
    >
      <path
        d="M16 2.5l11.5 4v7.6c0 7.2-4.8 12.8-11.5 15.9C9.3 26.9 4.5 21.3 4.5 14.1V6.5z"
        fill="none"
        stroke={color}
        strokeWidth="1.8"
      />
      <path
        d="M11 11h2.4v3.3L16.6 11h2.9l-3.6 4 3.8 5h-3l-2.4-3.4-.9 1v2.4H11z"
        fill={color}
      />
    </svg>
  );
};
